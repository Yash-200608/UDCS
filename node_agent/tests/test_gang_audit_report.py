"""M6c gang exposure audit: strict pairing of probe answers, DNS recorded, a private LAN target
required for a pass, and no account name in the report."""

from __future__ import annotations

import pytest

from udcs_agent.diagnostics import exposure_audit as audit

TARGETS = [
    {"role": "internet", "host": "1.1.1.1", "port": 443},
    {"role": "peer", "host": "192.0.2.1", "port": 29500},
    {"role": "lan_target", "host": "192.168.1.20", "port": 445},
]


def answers(result="blocked_local", n=None):
    items = [{"role": t["role"], "result": result, "code": 10013} for t in TARGETS]
    items.append({"role": "dns", "result": "failed", "code": 11001})
    return {"gang_network": items if n is None else items[:n]}


def report(targets=TARGETS, raw=None, removed=True):
    results, errors = audit.evaluate_gang_probe(targets, raw or answers())
    return audit.finish_gang_report(
        {"results": results, "errors": errors, "rules_removed": removed}
    )


def test_a_complete_blocked_run_with_a_private_lan_target_passes_and_records_dns():
    r = report()
    assert r["passed"] is True and r["dns_resolved"] is False
    assert [x["role"] for x in r["results"]][-1] == "dns"


@pytest.mark.parametrize("n", [0, 1, 3, 2])
def test_a_truncated_probe_fails(n):
    r = report(raw=answers(n=n))
    assert r["passed"] is False and r["errors"]


def test_an_extra_answer_fails():
    raw = answers()
    raw["gang_network"].append({"role": "x", "result": "blocked_local", "code": 0})
    assert report(raw=raw)["passed"] is False


def test_answers_out_of_plan_order_fail():
    raw = answers()
    raw["gang_network"][0], raw["gang_network"][2] = raw["gang_network"][2], raw["gang_network"][0]
    assert report(raw=raw)["passed"] is False


def test_without_a_private_lan_target_nothing_passes():
    r = report(
        targets=TARGETS[:2],
        raw={
            "gang_network": answers(n=2)["gang_network"]
            + [{"role": "dns", "result": "failed", "code": 0}]
        },
    )
    assert r["passed"] is False and any("LAN target" in e for e in r["errors"])


def test_a_public_class_lan_target_does_not_count_as_private():
    targets = [*TARGETS[:2], {"role": "lan_target", "host": "8.8.4.4", "port": 53}]
    raw = {"gang_network": answers()["gang_network"]}
    assert report(targets=targets, raw=raw)["passed"] is False


def test_a_reachable_lan_target_is_a_violation():
    raw = answers()
    raw["gang_network"][2]["result"] = "refused"
    r = report(raw=raw)
    assert r["passed"] is False and r["violations"]


def test_rules_not_removed_fails():
    assert report(removed=False)["passed"] is False


def test_the_gang_runner_field_names_no_account(monkeypatch):
    import getpass

    monkeypatch.setattr(getpass, "getuser", lambda: "someone")
    monkeypatch.setattr("udcs_agent.diagnostics.context._sid", lambda: "S-1-5-21-1-2-3-1001")
    assert "someone" not in audit._runner(with_user=False)
    assert audit._runner(with_user=False) in ("elevated", "standard")
