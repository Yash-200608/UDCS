"""Researcher CLI -> HTTPS controller -> scheduler -> Windows agent -> AppContainer ->
result upload -> researcher fetch, all real on this machine (ADR 0003).

User-code execution is disabled by default everywhere. These tests switch it on *in
memory, in this test process only*: the controller's flag through its settings, the
agent's constant by monkeypatching, and the node's eligibility through the real
administrator endpoint. The node must still measure a working AppContainer itself.
Nothing on disk or in any shipped default changes.
"""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import sys
import threading
import time
import warnings
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from udcs_agent.app import AgentApp
from udcs_agent.communication.client import ControllerClient
from udcs_agent.config import CREDENTIAL_FILENAME, AgentConfig, save_config
from udcs_agent.credentials import CredentialStore, NodeCredential
from udcs_agent.discovery import collect_inventory
from udcs_agent.discovery.nvidia import Nvml
from udcs_client import cli
from udcs_client.spec import load_spec, write_spec
from udcs_controller.auth.permissions import Role
from udcs_controller.auth.service import create_user
from udcs_portal.app import create_portal_app
from udcs_portal.settings import PortalSettings

pytestmark = [
    pytest.mark.e2e,
    pytest.mark.skipif(sys.platform != "win32", reason="Windows agent with AppContainer"),
]
PASSWORD = "e2e-researcher-pass"

MAIN = """\
import json, os, sys
from analysis.stats import mean
cfg = json.load(open("config.json"))
values = cfg["values"]
print("computing the mean of", len(values), "values")
with open("out/result.json", "w") as f:
    json.dump({"mean": mean(values), "n": len(values)}, f)
os.makedirs("out/plots", exist_ok=True)
with open("out/plots/summary.txt", "w") as f:
    f.write("ok\\n")
sys.exit(0)
"""
SLOW = "import time\nfor _ in range(600):\n    time.sleep(0.5)\n"


def _wait(predicate, timeout, interval=0.5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return None


def _udcs(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(list(argv), out=out, err=err, ask=lambda _p: "", ask_secret=lambda _p: PASSWORD)
    return code, out.getvalue(), err.getvalue()


class Node:
    def __init__(self, controller, data_dir: Path, token: str, name: str) -> None:
        self.data_dir = data_dir
        config = AgentConfig(controller_url=controller.url, ca_bundle=controller.ca_file)
        save_config(data_dir, config)
        with Nvml() as nvml:
            inventory = collect_inventory(nvml)
        with ControllerClient(config) as client:
            enrolled = client.enroll(token, inventory, name)
        self.node_id = str(enrolled.node_id)
        CredentialStore(data_dir / CREDENTIAL_FILENAME).save(
            NodeCredential(node_id=enrolled.node_id, secret=enrolled.node_credential)
        )
        self.app: AgentApp | None = None
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        self.app = AgentApp(self.data_dir, stop=threading.Event(), helper_channel=False, max_jobs=1)
        self.thread = threading.Thread(target=self.app.run, name="pkg-node", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        if self.app is not None and self.thread is not None:
            self.app.stop.set()
            self.thread.join(timeout=30)
        self.app = self.thread = None


@pytest.fixture
def world(request, controller_factory, tmp_path, monkeypatch):
    import udcs_agent.jobs as agent_jobs

    monkeypatch.setattr(agent_jobs, "USER_CODE_ENABLED", True)
    monkeypatch.setattr(agent_jobs, "running_as_local_system", lambda: True)  # this process only
    monkeypatch.setenv("UDCS_CONFIG_DIR", str(tmp_path / "researcher-config"))
    monkeypatch.delenv("UDCS_TOKEN", raising=False)
    timing = {"heartbeat_interval_seconds": 5, "job_lease_seconds": 60}
    timing.update(getattr(request, "param", {}))
    controller = controller_factory(tokens=1, user_code_enabled=True, **timing)
    with controller.app.state.sessionmaker() as db:
        create_user(db, username="ada", display_name="Ada", password=PASSWORD, role=Role.RESEARCHER)
        db.commit()
    http = httpx.Client(
        base_url=f"{controller.url}/api/v1",
        verify=str(controller.ca_file),
        timeout=controller.request_timeout,
    )
    token = http.post(
        "/auth/login", json={"username": "itadmin", "password": controller.admin_password}
    ).json()["access_token"]
    admin = {"Authorization": f"Bearer {token}"}
    node = Node(controller, tmp_path / "node", controller.tokens[0], "pkg-node")
    node.start()
    try:
        # The node must measure a working AppContainer and report it before it is
        # useful; the administrator then makes it eligible.
        ready = _wait(
            lambda: any(
                c.get("name") == "appcontainer" and c.get("verified")
                for c in (
                    (
                        http.get(f"/admin/nodes/{node.node_id}", headers=admin)
                        .json()
                        .get("inventory")
                        or {}
                    ).get("isolation", [])
                )
            ),
            timeout=180,
        )
        assert ready, "the node never reported a verified AppContainer"
        # The real procedure needs a SYSTEM-context exposure audit of this image. This
        # test runs as an interactive user, so it records a synthetic report instead:
        # it exercises the pipeline, not the lab-image gate (which it cannot pass here).
        info = http.get(f"/admin/nodes/{node.node_id}", headers=admin).json()["inventory"]["os"]
        recorded = http.post(
            f"/admin/nodes/{node.node_id}/exposure-audits",
            headers=admin,
            json={
                "generated_at": __import__("datetime")
                .datetime.now(__import__("datetime").UTC)
                .isoformat(),
                "hostname": info["hostname"],
                "os_release": info["release"],
                "os_version": info["version"],
                "build": 1,
                "agent_version": "test",
                "runner": "NT AUTHORITY\\SYSTEM (synthetic e2e report)",
                "appcontainer": True,
                "integrity_rid": 4096,
                "privileges": ["SeChangeNotifyPrivilege"],
            },
        )
        assert recorded.status_code == 201, recorded.text
        made = http.post(
            f"/admin/nodes/{node.node_id}/user-code",
            headers=admin,
            json={"allowed": True, "reason": "e2e package execution test"},
        )
        assert made.status_code == 200 and made.json()["user_code_ready"], made.text
        code, _, err = _udcs(
            "--server",
            controller.url,
            "--ca-bundle",
            str(controller.ca_file),
            "login",
            "--username",
            "ada",
        )
        assert code == 0, err
        yield controller, http, admin, node, tmp_path
    finally:
        node.stop()
        http.close()


def _project(root: Path, main: str) -> Path:
    assert _udcs("init", str(root), "--name", "meanie")[0] == 0
    (root / "main.py").write_text(main, encoding="utf-8")
    (root / "analysis").mkdir()
    (root / "analysis" / "__init__.py").write_text("", encoding="utf-8")
    (root / "analysis" / "stats.py").write_text(
        "def mean(xs):\n    return sum(xs) / len(xs)\n", encoding="utf-8"
    )
    spec = (root / "udcs.toml").read_text(encoding="utf-8")
    spec += "\n[config]\nvalues = [1, 2, 3, 4]\n"
    (root / "udcs.toml").write_text(spec, encoding="utf-8")
    return root


def test_researcher_package_runs_in_appcontainer_and_results_are_fetched(world):
    _controller, http, admin, node, tmp = world
    project = _project(tmp / "meanie", MAIN)
    code, out, err = _udcs("submit", "-C", str(project), "--yes")
    assert code == 0, out + err
    job_id = next(line.split()[2] for line in out.splitlines() if line.startswith("submitted job"))

    code, out, err = _udcs("watch", job_id)
    assert code == 0, out + err
    job = http.get(f"/jobs/{job_id}", headers=admin).json()
    assert job["state"] == "succeeded" and job["exit_code"] == 0, job
    assert job["node_id"] == node.node_id

    target = tmp / "results"
    code, out, err = _udcs("fetch", job_id, "-o", str(target))
    assert code == 0, out + err
    assert json.loads((target / "result.json").read_text()) == {"mean": 2.5, "n": 4}
    assert (target / "plots" / "summary.txt").read_text() == "ok\n"
    assert "computing the mean of 4 values" in (target / "udcs-logs" / "stdout.txt").read_text()
    receipt = json.loads((target / "udcs-receipt.json").read_text())
    assert receipt["attempt"] == job["attempt"] and receipt["package"] == job["package"]
    logs = http.get(f"/jobs/{job_id}/logs", headers=admin).json()
    messages = [line["message"] for line in logs]
    assert any("package verified and staged" in m for m in messages)
    assert any("started (package, appcontainer)" in m for m in messages)

    # The node cleans up once the controller has acknowledged the result.
    staging = node.data_dir / "staging"
    assert _wait(lambda: not any(staging.iterdir()) if staging.exists() else True, timeout=60)


def test_cancelling_a_running_package_kills_it_and_cleans_up(world):
    _controller, http, admin, node, tmp = world
    project = _project(tmp / "slow", SLOW)
    code, out, err = _udcs("submit", "-C", str(project), "--yes")
    assert code == 0, out + err
    job_id = next(line.split()[2] for line in out.splitlines() if line.startswith("submitted job"))
    assert _wait(
        lambda: http.get(f"/jobs/{job_id}", headers=admin).json()["state"] == "running", 120
    ), http.get(f"/jobs/{job_id}/logs", headers=admin).json()[-5:]
    code, out, err = _udcs("cancel", job_id, "--yes")
    assert code == 0, out + err
    assert http.get(f"/jobs/{job_id}", headers=admin).json()["state"] == "cancelled"
    staging = node.data_dir / "staging"
    assert _wait(lambda: not staging.exists() or not any(staging.iterdir()), timeout=60), list(
        staging.iterdir()
    )
    outputs = http.get(f"/jobs/{job_id}/outputs", headers=admin).json()
    assert outputs["outputs"] is None  # a cancelled run publishes nothing


# Opt-in: `examples/cifar10_train` through the same path, needing real files on disk:
#   UDCS_CIFAR_ENV   a Python 3.12 site-packages with torch and torchvision
#   UDCS_CIFAR_DATA  a directory holding `cifar-10-batches-py/`
ENV_DIR = os.environ.get("UDCS_CIFAR_ENV")
DATA_DIR = os.environ.get("UDCS_CIFAR_DATA")
EXAMPLE = Path(__file__).parents[2] / "examples" / "cifar10_train"
needs_cifar = pytest.mark.skipif(
    not (ENV_DIR and DATA_DIR), reason="needs PyTorch and CIFAR-10 on disk"
)


def _ok(*argv: str) -> str:
    started = time.monotonic()
    code, out, err = _udcs(*argv)
    print(f"udcs {' '.join(argv[:2])}: exit {code}, {time.monotonic() - started:.0f} s")
    assert code == 0, out[-3000:] + err[-3000:]
    return out


def _seed_cache():
    """tests/e2e/seed_cache.py, which is also a command; tests/ is not an import path."""
    path = Path(__file__).with_name("seed_cache.py")
    spec = importlib.util.spec_from_file_location("seed_cache", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _simulate_an_idle_pc(monkeypatch) -> None:
    from udcs_agent.governor.interactive import InteractiveMonitor
    from udcs_agent.governor.signals import SignalCollector
    from udcs_shared.protection import InteractiveState

    # A GPU job goes only to a PC nobody is using (student-first policy). Whoever runs this
    # test is using theirs, so report it as empty -- in this process only. The CPU, memory
    # and paging pressure rules still act on the real machine.
    nobody = (InteractiveState.NO_USER, False)
    monkeypatch.setattr(InteractiveMonitor, "__call__", lambda _self: nobody)
    # SIMULATED as well: the GPU work of everyone but UDCS reads as zero. On this PC the
    # desktop compositor alone is above the 10% that holds a GPU job, which an unused lab PC
    # would not have (assumed, not measured). UDCS's own GPU use, CUDA, the scheduler, the
    # agent and the sandbox are real, and no shipped policy value changes.
    collect = SignalCollector.collect

    def with_idle_gpu(self, usage, *, maintenance=False):
        signals, measured = collect(self, usage, maintenance=maintenance)
        return dataclasses.replace(signals, gpu_other_percent=0.0), measured

    monkeypatch.setattr(SignalCollector, "collect", with_idle_gpu)
    if os.environ.get("UDCS_E2E_IDLE_PAGING") == "1":
        _simulate_idle_paging(monkeypatch)


IDLE_PAGING_SECONDS = 900  # enough for one staging and training, then real readings again


def _simulate_idle_paging(monkeypatch) -> None:
    """Opt-in (UDCS_E2E_IDLE_PAGING=1), for a PC that is in use while the test runs: report
    no hard faults for a bounded time, in this process only. One reading above the limit
    restarts the calm period, so bursts from unrelated programs can hold a job for ever.
    How often the real reading was above the shipped limit is printed."""
    from udcs_agent.governor.signals import SignalCollector
    from udcs_shared.protection import ProtectionPolicy

    collect = SignalCollector.collect
    limit = ProtectionPolicy().hard_faults_constrained_per_second
    until = time.monotonic() + IDLE_PAGING_SECONDS
    hidden = {"ticks": 0}

    def with_idle_paging(self, usage, *, maintenance=False):
        signals, measured = collect(self, usage, maintenance=maintenance)
        real = signals.hard_faults_per_second
        if time.monotonic() >= until or real is None:
            return signals, measured
        if real > limit:
            hidden["ticks"] += 1
            if hidden["ticks"] % 10 == 1:
                print(f"SIMULATED idle paging: hid {hidden['ticks']} readings above {limit:.0f}/s")
        return dataclasses.replace(signals, hard_faults_per_second=0.0), measured

    monkeypatch.setattr(SignalCollector, "collect", with_idle_paging)


@pytest.fixture
def restricted_workloads(monkeypatch):
    """Run package workloads with the restricted token of ADR 0004, as far as a test that
    is not SYSTEM can: only the logon SID stays enabled and the user is deny-only. The
    service's own identity (SYSTEM, the agent's service SID) is NOT exercised. Ask for this
    before `world`, so the agent starts with it."""
    from udcs_agent.winplat import appcontainer as ac

    own = ac.own_token()
    logon = next(s for s, a in own.groups.items() if a & 0xC0000000 == 0xC0000000)
    identity = ac.WorkloadIdentity(logon, frozenset({own.user}))
    monkeypatch.setattr(ac, "workload_identity", lambda: identity)
    used: list[str] = []
    check = ac.launch_in_appcontainer

    def counting(*args, **kwargs):
        used.append("restricted")
        return check(*args, **kwargs)

    monkeypatch.setattr(ac, "launch_in_appcontainer", counting)
    try:
        yield used
    finally:
        ac.revoke(Path(sys._base_executable).parent, logon)


def _seed_inputs(controller, node):
    """Blobs of an earlier run: a seeded run does not upload or download them again."""
    seed_cache = _seed_cache()
    state = controller.app.state
    seeded = seed_cache.load(state.blob_store.root, node.data_dir, state.sessionmaker)
    print(f"seed cache {seed_cache.cache_dir() or 'off'}: {seeded} blobs loaded", flush=True)
    return seed_cache


def _publish_inputs(http, admin, sign_in) -> tuple[str, str]:
    """The administrator publishes and approves the PyTorch environment and the dataset."""

    def publish(*argv: str) -> str:
        out = _ok(*argv, "--yes")
        digest = next(line.split()[-1] for line in out.splitlines() if "registered" in line)
        approved = http.post(f"/admin/packages/{digest}/approve", headers=admin)
        assert approved.status_code == 200, approved.text
        return digest

    sign_in("itadmin")  # only an administrator may upload files above max_file_bytes
    environment = publish(
        "env", "push", ENV_DIR, "--name", "torch-cu126", "--python", "3.12",
        "--platform", "win_amd64",
    )  # fmt: skip
    return environment, publish("dataset", "push", DATA_DIR, "--name", "cifar10", "--version", "1")


@needs_cifar
# The shipped heartbeat and lease, not the short ones above: staging PyTorch must survive them.
@pytest.mark.parametrize(
    "world", [{"heartbeat_interval_seconds": 15, "job_lease_seconds": 120}], indirect=True
)
def test_cifar10_example_trains_end_to_end(world, monkeypatch):
    _simulate_an_idle_pc(monkeypatch)
    controller, http, admin, node, tmp = world
    seed_cache = _seed_inputs(controller, node)
    server = ("--server", controller.url, "--ca-bundle", str(controller.ca_file))

    def sign_in(username: str) -> None:
        from udcs_client import cli

        password = controller.admin_password if username == "itadmin" else PASSWORD
        code = cli.main(
            [*server, "login", "--username", username],
            ask=lambda _p: "",
            ask_secret=lambda _p: password,
        )
        assert code == 0

    environment, dataset = _publish_inputs(http, admin, sign_in)

    sign_in("ada")
    project = tmp / "cifar10"
    shutil.copytree(EXAMPLE, project, ignore=shutil.ignore_patterns("__pycache__"))
    _ok("env", "use", environment, "-C", str(project))
    pins = ["torch==2.14.1", "torchvision==0.29.1"]  # the pins the example's file names
    spec = load_spec(project / "udcs.toml")
    env_section = spec.environment.model_copy(update={"requirements": pins})
    write_spec(project / "udcs.toml", spec.model_copy(update={"environment": env_section}))
    _ok("dataset", "add", "train", dataset, "-C", str(project))
    _ok("check", "-C", str(project))
    out = _ok("submit", "-C", str(project), "--memory-mb", "4096", "--yes")
    job_id = next(line.split()[2] for line in out.splitlines() if line.startswith("submitted job"))

    seen: list[tuple] = []

    def finished():
        try:
            job = http.get(f"/jobs/{job_id}", headers=admin).json()
        except httpx.TransportError:  # an idle connection the server closed; ask again
            return None
        now = (job["state"], job["attempt"])
        if now not in seen:
            seen.append(now)
            print(
                f"{time.monotonic() - started:6.0f} s  job {now[0]}, attempt {now[1]}", flush=True
            )
        return job if job["state"] in ("succeeded", "failed", "cancelled") else None

    started = time.monotonic()
    job = _wait(finished, timeout=2400, interval=2)
    logs = http.get(f"/jobs/{job_id}/logs?limit=200", headers=admin).json()
    tail = "\n".join(f"{line['attempt']}: {line['message']}" for line in logs[-60:])
    print(f"job finished after {time.monotonic() - started:.0f} s\n{tail}")
    assert job and job["state"] == "succeeded", json.dumps(job, indent=1) + "\n" + tail
    print("attempt", job["attempt"])
    assert job["attempt"] == 1, "a lease was lost while staging"

    results = Path(os.environ.get("UDCS_CIFAR_RESULTS") or tmp / "results")
    _ok("fetch", job_id, "-o", str(results))
    metrics = json.loads((results / "metrics.json").read_text(encoding="utf-8"))
    assert metrics["device"].startswith("NVIDIA"), metrics["device"]
    assert len(metrics["epochs"]) == 5 and metrics["epochs"][-1]["test_accuracy"] > 0.5
    assert (results / "model.pt").stat().st_size > 100_000
    print(json.dumps(metrics["epochs"][-1]), metrics["seconds"])
    assert not any((node.data_dir / "staging").glob("*")) or _wait(
        lambda: not any((node.data_dir / "staging").iterdir()), timeout=300
    )
    try:
        print(f"seed cache: {seed_cache.save(tmp)} blobs added")
    except OSError as exc:  # a full disk must not fail a run that has already passed
        warnings.warn(f"seed cache not saved: {exc}", stacklevel=1)


@needs_cifar
@pytest.mark.parametrize(
    "world", [{"heartbeat_interval_seconds": 15, "job_lease_seconds": 120}], indirect=True
)
def test_code_written_in_the_portal_trains_on_the_gpu(restricted_workloads, world, monkeypatch):
    """A researcher types the code into the portal, submits it there, and reads the log and
    the results there. Portal, controller, agent, sandbox and GPU are the real ones; the
    browser is a test client. The same machine simulations apply as above."""
    _simulate_an_idle_pc(monkeypatch)
    controller, http, admin, node, tmp = world
    seed_cache = _seed_inputs(controller, node)
    server = ("--server", controller.url, "--ca-bundle", str(controller.ca_file))

    def sign_in(username: str) -> None:
        from udcs_client import cli

        password = controller.admin_password if username == "itadmin" else PASSWORD
        code = cli.main(
            [*server, "login", "--username", username],
            ask=lambda _p: "",
            ask_secret=lambda _p: password,
        )
        assert code == 0

    environment, dataset = _publish_inputs(http, admin, sign_in)

    public = "https://portal.test"
    app = create_portal_app(
        PortalSettings(
            controller_url=controller.url,
            ca_bundle=controller.ca_file,
            public_origin=public,
            tmp_dir=tmp / "portal",
            log_json=False,
        )
    )
    with TestClient(app, base_url=public, follow_redirects=False) as browser:
        csrf = re.compile(r'name="csrf" value="([^"]+)"')
        same_origin = {"Origin": public, "Sec-Fetch-Site": "same-origin"}

        def post(url: str, page: str, **data) -> httpx.Response:
            token = csrf.search(browser.get(page).text).group(1)
            return browser.post(url, data={"csrf": token, **data}, headers=same_origin)

        response = post("/signin", "/signin", username="ada", password=PASSWORD)
        assert response.status_code == 303, response.text[:500]
        code_text = (EXAMPLE / "src" / "train.py").read_text(encoding="utf-8")
        response = post(
            "/projects/write",
            "/projects/write",
            name="cifar-from-the-portal",
            code=code_text.replace("\n", "\r\n"),  # as a textarea sends it
            resource_class="gpu",
            environment=environment,
            dataset=dataset,
            dataset_name="train",
            memory_mb="4096",
        )
        assert response.status_code == 303, response.text[:1500]
        workspace = response.headers["location"]
        response = post(f"{workspace}/submit", workspace, memory_mb="4096")
        assert response.status_code == 303, response.text[:1500]
        job_url = response.headers["location"]
        job_id = job_url.rsplit("/", 1)[1]
        started = time.monotonic()

        def finished():
            try:
                job = http.get(f"/jobs/{job_id}", headers=admin).json()
            except httpx.TransportError:
                return None
            return job if job["state"] in ("succeeded", "failed", "cancelled") else None

        job = _wait(finished, timeout=2400, interval=2)
        logs = http.get(f"/jobs/{job_id}/logs?limit=200", headers=admin).json()
        tail = "\n".join(f"{line['attempt']}: {line['message']}" for line in logs[-60:])
        print(f"job finished after {time.monotonic() - started:.0f} s\n{tail}")
        assert job and job["state"] == "succeeded", json.dumps(job, indent=1) + "\n" + tail

        assert restricted_workloads, "no workload was launched through the new token path"
        print(f"restricted-token launches: {len(restricted_workloads)}")

        page = browser.get(job_url)
        assert page.status_code == 200 and f"{job_url}/outputs" in page.text, page.text[:1500]
        assert "test_accuracy" in browser.get(f"{job_url}/partials/logs").text
        listing = browser.get(f"{job_url}/outputs")
        links = sorted(set(re.findall(rf'href="({job_url}/outputs/\d+)"', listing.text)))
        recorded = http.get(f"/jobs/{job_id}/outputs", headers=admin).json()["outputs"]["files"]
        assert len(links) == len(recorded) > 0, listing.text[:1500]
        results = Path(os.environ.get("UDCS_PORTAL_RESULTS") or tmp / "portal-results")
        fetched = {}
        for link in links:
            download = browser.get(link)
            assert download.status_code == 200, download.text[:500]
            fetched[hashlib.sha256(download.content).hexdigest()] = download.content
        for item in recorded:  # exactly the bytes the node reported
            target = results / item["path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(fetched[item["sha256"]])
        metrics = json.loads((results / "metrics.json").read_text(encoding="utf-8"))
        assert metrics["device"].startswith("NVIDIA"), metrics["device"]
        assert metrics["epochs"][-1]["test_accuracy"] > 0.5
        print(json.dumps(metrics["epochs"][-1]), metrics["seconds"])

        # Back to the code, to change it and run again.
        response = post(f"{job_url}/edit", job_url)
        assert response.status_code == 303, response.text[:1500]
        editor = browser.get(response.headers["location"])
        assert "Train a CIFAR-10 classifier" in editor.text
    try:
        print(f"seed cache: {seed_cache.save(tmp)} blobs added")
    except OSError as exc:
        warnings.warn(f"seed cache not saved: {exc}", stacklevel=1)
