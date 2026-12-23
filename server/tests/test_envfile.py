from __future__ import annotations

import pytest
from udcs_server import envfile


def test_envfile_roundtrip(tmp_path):
    path = tmp_path / "c.env"
    envfile.merge_write(path, {"UDCS_A": "1", "UDCS_B": "x=y z"}, keep_existing=False)
    assert envfile.read(path) == {"UDCS_A": "1", "UDCS_B": "x=y z"}


def test_merge_keeps_existing_on_upgrade(tmp_path):
    path = tmp_path / "c.env"
    envfile.merge_write(path, {"UDCS_A": "old", "UDCS_KEEP": "k"}, keep_existing=False)
    envfile.merge_write(path, {"UDCS_A": "new", "UDCS_NEW": "n"}, keep_existing=True)
    assert envfile.read(path) == {"UDCS_A": "old", "UDCS_KEEP": "k", "UDCS_NEW": "n"}


def test_merge_without_keep_overwrites(tmp_path):
    path = tmp_path / "c.env"
    envfile.merge_write(path, {"UDCS_A": "old"}, keep_existing=False)
    envfile.merge_write(path, {"UDCS_A": "new"}, keep_existing=False)
    assert envfile.read(path)["UDCS_A"] == "new"


@pytest.mark.parametrize("bad", ["a\nUDCS_EVIL=1", "a\rb", "a\x00b"])
def test_newline_in_value_refused(tmp_path, bad):
    with pytest.raises(ValueError):
        envfile.merge_write(tmp_path / "c.env", {"UDCS_A": bad}, keep_existing=False)


def test_comments_and_blank_lines_ignored(tmp_path):
    path = tmp_path / "c.env"
    path.write_text("# written by the installer\n\nUDCS_A=1\n", encoding="utf-8")
    assert envfile.read(path) == {"UDCS_A": "1"}


def test_missing_file_reads_empty(tmp_path):
    assert envfile.read(tmp_path / "none.env") == {}
