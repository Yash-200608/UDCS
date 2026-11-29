"""NVIDIA GPU inventory from a short-lived child process (I-2 fix 2).

nvmlInit() makes a fixed ~21-23 MiB allocation inside nvml.dll that is never released
while the process lives (docs/research/2026-11-28-i2-service-memory.md). The service
therefore never loads NVML itself: an enrolled agent's controller link asks a child
interpreter for the GPU inventory, validates its answer, and the child exits.

Parent side, `probe_gpus()`: absolute interpreter path, isolated mode (`-I -B`), no shell,
a minimal environment, a hard timeout, at most MAX_OUTPUT_BYTES of stdout, and strict
JSON plus contract (`GpuInfo`) validation. Any failure is reported as a failed probe,
never as "no GPUs".

Child side, `child_main()`: runs NVML in its own process and prints exactly one JSON
object, {"gpus": [...], "error": str | null}, on stdout.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from udcs_shared.hardware import GpuInfo

logger = logging.getLogger(__name__)

PROBE_TIMEOUT_SECONDS = 15.0
KILL_WAIT_SECONDS = 3.0  # after a timeout's kill; then the child is abandoned
MAX_OUTPUT_BYTES = 64 * 1024  # 32 GPUs of GpuInfo are a few KiB
MAX_GPUS = 32
MAX_ERROR_CHARS = 512
CACHE_SECONDS = 60.0  # link setup and the runner's first inventory share one probe
_CHILD_ENV = ("SYSTEMROOT", "WINDIR", "PROGRAMFILES", "PROGRAMW6432")  # pynvml's DLL lookup
_CREATE_NO_WINDOW = 0x08000000


@dataclass(frozen=True)
class GpuProbeResult:
    """`ok` means the child ran and answered validly; its `error` is then NVML's own
    verdict (e.g. driver not loaded). `ok=False` is a failed probe: nothing is known."""

    ok: bool
    gpus: tuple[GpuInfo, ...] = ()
    error: str | None = None


def child_main() -> int:
    """Child entry point. Never prints anything but the one JSON object."""
    from udcs_agent.discovery.nvidia import Nvml

    with Nvml() as nvml:
        gpus = nvml.gpu_inventory()
        error = nvml.error
    payload = {"gpus": [g.model_dump(mode="json") for g in gpus], "error": error}
    sys.stdout.write(json.dumps(payload))
    sys.stdout.flush()
    return 0


def _interpreter() -> str:
    return getattr(sys, "_base_executable", None) or sys.executable


def _argv(python: str) -> list[str]:
    paths = [p for p in sys.path if p and Path(p).is_dir()]
    code = (
        f"import sys; sys.path[:0] = {paths!r}; "
        "from udcs_agent.discovery.gpu_child import child_main; sys.exit(child_main())"
    )
    return [python, "-I", "-B", "-c", code]


def _child_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k.upper() in _CHILD_ENV}


def parse_output(raw: bytes) -> GpuProbeResult:
    """Strict validation of the child's stdout. Anything unexpected is a failed probe."""
    if len(raw) > MAX_OUTPUT_BYTES:
        return GpuProbeResult(ok=False, error="GPU probe output exceeded the size limit")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):  # RecursionError: deep nesting
        return GpuProbeResult(ok=False, error="GPU probe produced malformed output")
    if not isinstance(data, dict) or set(data) != {"gpus", "error"}:
        return GpuProbeResult(ok=False, error="GPU probe produced an unexpected document")
    gpus, error = data["gpus"], data["error"]
    if not isinstance(gpus, list) or len(gpus) > MAX_GPUS:
        return GpuProbeResult(ok=False, error="GPU probe produced an invalid GPU list")
    if error is not None and (not isinstance(error, str) or len(error) > MAX_ERROR_CHARS):
        return GpuProbeResult(ok=False, error="GPU probe produced an invalid error field")
    try:
        parsed = tuple(GpuInfo.model_validate(g) for g in gpus)
    except ValidationError:
        return GpuProbeResult(ok=False, error="GPU probe produced an invalid GPU record")
    return GpuProbeResult(ok=True, gpus=parsed, error=error)


def probe_gpus(
    *,
    python: str | None = None,
    timeout: float = PROBE_TIMEOUT_SECONDS,
    argv: list[str] | None = None,
) -> GpuProbeResult:
    """Run the child once. `argv` is for tests only (its argv[0] is still checked)."""
    python = python or _interpreter()
    command = argv or _argv(python)
    if not Path(command[0]).is_absolute() or not Path(command[0]).is_file():
        return GpuProbeResult(ok=False, error="GPU probe interpreter is not an absolute file path")
    try:
        process = subprocess.Popen(  # noqa: S603 -- fixed argv, own interpreter, no shell
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=_child_env(),
            creationflags=_CREATE_NO_WINDOW if sys.platform == "win32" else 0,
        )
    except OSError as exc:
        return GpuProbeResult(ok=False, error=f"GPU probe could not start: {exc}"[:MAX_ERROR_CHARS])
    chunks: list[bytes] = []

    def read() -> None:  # bounded: never more than MAX_OUTPUT_BYTES + 1 in memory
        assert process.stdout is not None
        remaining = MAX_OUTPUT_BYTES + 1
        while remaining > 0:
            chunk = process.stdout.read(min(remaining, 8192))
            if not chunk:
                return
            chunks.append(chunk)
            remaining -= len(chunk)
        process.kill()  # over the limit: stop the child now rather than let it block

    reader = threading.Thread(target=read, name="udcs-gpu-probe-reader", daemon=True)
    reader.start()
    try:
        try:
            code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            try:
                # Bounded: a child stuck inside the driver may not die even when killed.
                process.wait(timeout=KILL_WAIT_SECONDS)
            except subprocess.TimeoutExpired:
                logger.warning("GPU probe child did not exit after kill; abandoning it")
            reader.join(1.0)
            return GpuProbeResult(ok=False, error=f"GPU probe timed out after {timeout:.0f} s")
        reader.join(timeout)
    finally:
        # Close the pipe only once the reader is done: a reader still blocked in read()
        # holds the buffered pipe's lock, and close() would wait on it forever. An
        # abandoned child's pipe is left to the daemon reader and process exit instead.
        if process.stdout is not None and not reader.is_alive():
            process.stdout.close()
    raw = b"".join(chunks)
    if len(raw) > MAX_OUTPUT_BYTES:
        return GpuProbeResult(ok=False, error="GPU probe output exceeded the size limit")
    if code != 0:
        return GpuProbeResult(ok=False, error=f"GPU probe exited with code {code}")
    return parse_output(raw)


class ChildGpuInventory:
    """GPU source for the controller link: probes in a child, caches a success briefly,
    and keeps the last known-good result when a probe fails, so a transient failure is
    never reported as "this node has no GPU"."""

    def __init__(
        self,
        probe: Callable[[], GpuProbeResult] = probe_gpus,
        *,
        cache_seconds: float = CACHE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._probe = probe
        self._cache_seconds = cache_seconds
        self._clock = clock
        self._last_good: GpuProbeResult | None = None
        self._last_good_at: float | None = None
        self.consecutive_failures = 0

    def __call__(self) -> tuple[list[GpuInfo], str | None]:
        now = self._clock()
        if self._last_good is not None and self._last_good_at is not None:
            if now - self._last_good_at < self._cache_seconds:
                return list(self._last_good.gpus), self._last_good.error
        try:
            result = self._probe()
        except Exception as exc:
            # Called from controller-link setup (before the governor starts) and from the
            # runner loop: an escaping exception would crash the service or the link.
            logger.exception("GPU inventory probe raised")
            result = GpuProbeResult(
                ok=False, error=f"GPU probe raised {type(exc).__name__}"[:MAX_ERROR_CHARS]
            )
        if result.ok:
            self._last_good, self._last_good_at = result, now
            self.consecutive_failures = 0
            return list(result.gpus), result.error
        self.consecutive_failures += 1
        if self._last_good is not None:
            logger.warning(
                "GPU inventory refresh failed; keeping the last known-good inventory",
                extra={"reason": result.error, "failures": self.consecutive_failures},
            )
            return list(self._last_good.gpus), self._last_good.error
        # Nothing known yet: report the failure explicitly (never a silent zero).
        logger.warning("GPU inventory probe failed", extra={"reason": result.error})
        return [], result.error
