"""Gangs from the researcher's side (ADR 0005, M6b): `submit --gang N` and `status`,
against the real controller in-process. Catalog gangs need the controller's test
setting `gang_allow_catalog`; real gangs are package jobs (user code)."""

from __future__ import annotations

import re

import pytest

from udcs_client.output import Exit

GANG_ID = re.compile(r"gang ([0-9a-f-]{36})")


@pytest.fixture
def catalog_gangs(app):
    app.state.settings = app.state.settings.model_copy(update={"gang_allow_catalog": True})


def test_submit_gang_creates_one_gang_group(h, logged_in, app, catalog_gangs):
    result = logged_in("submit", "--catalog", "cpu", "--units", "5", "--gang", "2", "--name", "d")
    assert result.code == 0, result.err
    assert "2 ranks" in result.out and "nodes are free at once" in result.out
    [group] = h.api_client(app, "ada").get("/job-groups").json()
    assert group["mode"] == "gang" and group["task_count"] == 2 and group["max_failures"] is None


@pytest.mark.parametrize(
    ("extra", "why"),
    [(("--tasks", "3"), "cannot be combined"), (("--max-failures", "1"), "array")],
)
def test_gang_options_that_make_no_sense_are_refused_locally(logged_in, extra, why):
    result = logged_in("submit", "--catalog", "cpu", "--gang", "2", *extra)
    assert result.code == Exit.USAGE and why in result.err
    assert logged_in.sent("POST", "/job-groups") == 0


@pytest.mark.parametrize("size", ["1", "17", "two"])
def test_gang_size_is_checked_before_anything_is_sent(logged_in, size, capsys):
    with pytest.raises(SystemExit) as exit_info:
        logged_in("submit", "--catalog", "cpu", "--gang", size)
    assert exit_info.value.code == 2
    assert logged_in.sent("POST", "/job-groups") == 0
    capsys.readouterr()


def test_a_refused_catalog_gang_explains_why(logged_in):
    result = logged_in("submit", "--catalog", "cpu", "--gang", "2")
    assert result.code != 0 and "gang_allow_catalog" in result.err


def test_status_shows_the_gang_phase_and_its_ranks(h, logged_in, app, catalog_gangs):
    result = logged_in("submit", "--catalog", "cpu", "--units", "5", "--gang", "2")
    gang_id = GANG_ID.search(result.out).group(1)
    status = logged_in("status", gang_id)
    assert status.code == 0, status.err
    assert "2 ranks" in status.out
    assert "gang: waiting (0 of 2 nodes offering), attempt 0" in status.out
    assert "rank 0: queued" in status.out and "rank 1: queued" in status.out
