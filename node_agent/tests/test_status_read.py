"""Reading the governor's status while the agent is replacing it.

Windows can refuse to open a file at the moment it is replaced. CI hit that in an
agent test, and `udcs-agent status` read the same file the same way.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from udcs_agent import cli


@pytest.fixture
def status_file(tmp_path: Path) -> Path:
    path = tmp_path / "status" / "governor.json"
    path.parent.mkdir()
    path.write_text('{"ticks": 7}', encoding="utf-8")
    return path


def _refuse_reads(monkeypatch, times: int | None) -> list[Path]:
    """Refuse the first `times` reads, or every read if None. Returns the reads made."""
    read_text = Path.read_text
    reads: list[Path] = []

    def refusing(path, *args, **kwargs):
        reads.append(path)
        if times is None or len(reads) <= times:
            raise PermissionError(13, "Permission denied", str(path))
        return read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", refusing)
    return reads


def _status_command(tmp_path: Path) -> int:
    return cli.main(["--data-dir", str(tmp_path), "status"])


def test_status_command_retries_a_refused_read(tmp_path, status_file, monkeypatch, capsys):
    reads = _refuse_reads(monkeypatch, times=3)

    assert _status_command(tmp_path) == 0

    assert '{"ticks": 7}' in capsys.readouterr().out
    assert len(reads) == 4


def test_a_refusal_that_persists_is_explained_not_traced(tmp_path, status_file, monkeypatch):
    reads = _refuse_reads(monkeypatch, times=None)

    with pytest.raises(SystemExit, match=r"cannot read .*governor\.json.*administrator"):
        _status_command(tmp_path)

    assert 1 < len(reads) <= 50  # retried, but not for ever


def test_status_command_still_says_when_there_is_no_status(tmp_path):
    with pytest.raises(SystemExit, match="no status yet"):
        _status_command(tmp_path)
