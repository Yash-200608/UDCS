"""The committed OpenAPI snapshot is the drift alarm for the API the web apps depend on."""

from __future__ import annotations

import json
from pathlib import Path

from udcs_controller.openapi_snapshot import canonical_openapi

SNAPSHOT = Path(__file__).resolve().parents[2] / "docs" / "api" / "openapi.json"


def test_openapi_matches_snapshot() -> None:
    committed = SNAPSHOT.read_bytes().decode("utf-8").replace("\r\n", "\n")
    assert committed == canonical_openapi(), (
        "OpenAPI schema drifted from docs/api/openapi.json. If the change is intended, run "
        "`uv run python tools/openapi_snapshot.py` and review the diff: backend renames can "
        "break the portal/console view-models."
    )


def test_openapi_is_deterministic() -> None:
    assert canonical_openapi() == canonical_openapi()


def test_snapshot_contains_w1_additions() -> None:
    schema = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    paths = schema["paths"]
    schemas = schema["components"]["schemas"]

    assert "get" in paths["/api/v1/admin/packages"]
    assert "last_report_at" in schemas["JobOut"]["properties"]
    utilization = schemas["ResourceSummary"]["properties"]["utilization"]
    assert "PoolUtilization" in json.dumps(utilization)
    assert "PoolUtilization" in schemas

    for path in ("/api/v1/jobs", "/api/v1/admin/audit-events", "/api/v1/admin/packages"):
        names = [p["name"] for p in paths[path]["get"]["parameters"]]
        assert "before" in names, path


def test_snapshot_contains_m6a_job_groups() -> None:
    schema = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    paths = schema["paths"]
    schemas = schema["components"]["schemas"]

    assert "post" in paths["/api/v1/job-groups"] and "get" in paths["/api/v1/job-groups"]
    assert "get" in paths["/api/v1/job-groups/{group_id}"]
    assert "get" in paths["/api/v1/job-groups/{group_id}/tasks"]
    assert "post" in paths["/api/v1/job-groups/{group_id}/cancel"]
    names = [p["name"] for p in paths["/api/v1/job-groups"]["get"]["parameters"]]
    assert "before" in names
    assert {"group_id", "task_index"} <= set(schemas["JobOut"]["properties"])
    assert {"counts", "failed_tasks", "state", "max_failures"} <= set(
        schemas["JobGroupOut"]["properties"]
    )
    assert {"task_index", "task_count"} <= set(schemas["JobSpec"]["properties"])
