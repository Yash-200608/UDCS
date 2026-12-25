"""A refused request body must not cost more than an accepted one.

Pydantic builds an error object, hundreds of bytes, for every bad value: 125,000 `{}` where
files belong were 375,000 errors and about 480 MiB. The request contracts therefore stop early.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from udcs_shared.agent_api import EnrollRequest, HeartbeatRequest, InventoryUpdate
from udcs_shared.exposure import ExposureReport
from udcs_shared.jobs import CheckpointUpload, JobSyncRequest
from udcs_shared.packages import OutputManifest, PackageManifest

MANY = 2_000
MEMBERS = {f"k{i}": 0 for i in range(MANY)}
# Lists within their `max_length`, each item with as many unknown members as are reported by
# name: stopping at `max_length` does not help here.
UNKNOWN = {f"k{i}": 0 for i in range(16)}
FULL_SYNC = {"reports": [{**UNKNOWN, "logs": [UNKNOWN] * 50}] * 64}
FULL_INVENTORY = {
    "inventory": {
        "disks": [UNKNOWN] * 64,
        "network_interfaces": [UNKNOWN] * 64,
        "gpus": [UNKNOWN] * 32,
    }
}


@pytest.mark.parametrize(
    ("model", "body"),
    [
        (PackageManifest, {"files": [{}] * MANY}),
        (PackageManifest, {"files": [0] * MANY}),
        (PackageManifest, {"files": [MEMBERS]}),
        (PackageManifest, {"lock": [{}] * MANY}),
        (PackageManifest, {"requirements": [{}] * 500}),
        (PackageManifest, MEMBERS),
        (PackageManifest, {"limits": MEMBERS}),
        (OutputManifest, {"attempt": 1, "files": [{}] * MANY}),
        (ExposureReport, {"findings": [{}] * MANY}),
        (ExposureReport, {"truncated": [0] * MANY}),
        (ExposureReport, {"coverage": dict.fromkeys(MEMBERS, "x")}),
        (ExposureReport, MEMBERS),
        (JobSyncRequest, {"reports": [{}] * MANY}),
        (JobSyncRequest, {"reports": [MEMBERS]}),
        (JobSyncRequest, MEMBERS),
        (CheckpointUpload, MEMBERS),
        (EnrollRequest, MEMBERS),  # the one of these a caller without a credential reaches
        (EnrollRequest, {"inventory": MEMBERS}),
        (EnrollRequest, {"inventory": {"os": MEMBERS}}),
        (HeartbeatRequest, {"telemetry": MEMBERS}),
        (HeartbeatRequest, {"telemetry": {"protection": MEMBERS}}),
        (InventoryUpdate, {"inventory": MEMBERS}),
        (JobSyncRequest, FULL_SYNC),
        (EnrollRequest, FULL_INVENTORY),
    ],
    ids=lambda value: getattr(value, "__name__", None),
)
def test_the_number_of_errors_does_not_grow_with_the_body(model, body):
    with pytest.raises(ValidationError) as raised:
        model.model_validate(body)
    assert raised.value.error_count() <= 200


def test_one_unknown_member_is_still_named():
    with pytest.raises(ValidationError) as raised:
        CheckpointUpload.model_validate({"attmept": 1})
    assert ("attmept",) in [error["loc"] for error in raised.value.errors()]
