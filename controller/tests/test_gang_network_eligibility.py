"""M6c unit 14 (docs/design/m6c-gang-network.md): the controller offers package gang ranks
only to nodes that send `gang_network=True`; catalog gangs and the wire are unchanged.

Nodes are fake agents talking to the real API (as in test_gangs.py)."""

from __future__ import annotations

import hashlib
import uuid

import pytest
from fastapi.testclient import TestClient

from udcs_controller.nodes.models import Node
from udcs_shared.agent_api import PROTOCOL_VERSION

API = "/api/v1"
RTX_3060 = (("NVIDIA GeForce RTX 3060", 12 * 2**30, "8.6"),)


class FakeNode:
    def __init__(self, app, body, headers, ip):
        self.id, self.headers = body["node_id"], headers
        self.http = TestClient(app, client=(ip, 50000))
        self.held: dict[str, dict] = {}

    def sync(self, *, user_code=True, gang_network=None, kinds=("cpu",)):
        capacity = {
            "accept": True,
            "slots": 1,
            "kinds": list(kinds),
            "memory_available_mb": 8192,
            "user_code": user_code,
            "python": "3.12" if user_code else None,
            "platform": "win_amd64" if user_code else None,
        }
        if gang_network is not None:
            capacity["gang_network"] = gang_network
        reports = [
            {
                "job_id": a["job_id"],
                "attempt": a["attempt"],
                "state": "running",
                "units_done": 1,
                **({"gang_attempt": a["gang"]["gang_attempt"]} if a.get("gang") else {}),
            }
            for a in self.held.values()
        ]
        response = self.http.post(
            f"{API}/agent/jobs/sync",
            headers=self.headers,
            json={"protocol_version": PROTOCOL_VERSION, "reports": reports, "capacity": capacity},
        )
        assert response.status_code == 200, response.text
        data = response.json()
        for assignment in data["assignments"]:
            self.held[assignment["job_id"]] = assignment
        return data

    def ranks(self):
        return [a for a in self.held.values() if a.get("gang")]


@pytest.fixture
def make_nodes(app, enroll, inventory_factory):
    counter = iter(range(1, 250))

    def _make(count, *, eligible=False):
        made = []
        for _ in range(count):
            i = next(counter)
            body, headers, _inv = enroll(
                inventory_factory(hostname=f"net-{i}", gpus=RTX_3060, appcontainer=eligible)
            )
            made.append(FakeNode(app, body, headers, f"10.0.0.{i}"))
        if eligible:
            from udcs_controller.nodes.service import node_image

            with app.state.sessionmaker() as db:
                for fake in made:
                    node = db.get(Node, uuid.UUID(fake.id))
                    node.user_code_allowed = True
                    node.user_code_image = node_image(node)
                db.commit()
        return made

    return _make


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _upload_package(client, headers) -> str:
    main = b"print('rank')\n"
    start = client.post(
        f"{API}/blobs/uploads", headers=headers, json={"sha256": _sha(main), "size": len(main)}
    ).json()
    if start["upload_id"] is not None:
        from udcs_shared.packages import CHUNK_RAW_SIZE_HEADER, CHUNK_SHA256_HEADER

        put = client.put(
            f"{API}/blobs/uploads/{start['upload_id']}",
            params={"offset": 0},
            content=main,
            headers={
                **headers,
                CHUNK_SHA256_HEADER: _sha(main),
                CHUNK_RAW_SIZE_HEADER: str(len(main)),
            },
        )
        assert put.status_code == 200, put.text
        done = client.post(f"{API}/blobs/uploads/{start['upload_id']}/complete", headers=headers)
        assert done.status_code == 200, done.text
    manifest = {
        "schema_version": 1,
        "kind": "package",
        "name": "ddp",
        "version": "1.0",
        "files": [{"path": "main.py", "sha256": _sha(main), "size": len(main)}],
        "entry": {"script": "main.py"},
    }
    response = client.post(f"{API}/packages", headers=headers, json=manifest)
    assert response.status_code == 201, response.text
    return response.json()["digest"]


def _gang(client, headers, template, tasks=2):
    response = client.post(
        f"{API}/job-groups",
        headers=headers,
        json={"name": "g", "mode": "gang", "tasks": tasks, "template": template},
    )
    assert response.status_code == 201, response.text
    return response.json()


def _tune(app, **changes):
    app.state.settings = app.state.settings.model_copy(update=changes)


def _settle(*nodes, rounds=3, **capacity):
    for _ in range(rounds):
        for node in nodes:
            node.sync(**capacity)


def test_package_ranks_go_only_to_nodes_that_offer_gang_networking(
    app, client, student_headers, make_nodes
):
    """Unit 14: no flag, no package rank; once both nodes send the flag the gang forms."""
    digest = _upload_package(client, student_headers)
    _tune(app, user_code_enabled=True)
    _gang(client, student_headers, {"kind": "cpu", "package": digest})
    a, b = make_nodes(2, eligible=True)

    _settle(a, b, user_code=True)  # an old agent: the field is absent
    _settle(a, b, user_code=True, gang_network=False)
    assert a.ranks() == [] and b.ranks() == []

    _settle(a, b, user_code=True, gang_network=True)  # the control: same nodes, now offering
    assert len(a.ranks()) == 1 and len(b.ranks()) == 1


def test_one_node_without_the_flag_keeps_the_whole_package_gang_unformed(
    app, client, student_headers, make_nodes
):
    digest = _upload_package(client, student_headers)
    _tune(app, user_code_enabled=True)
    _gang(client, student_headers, {"kind": "cpu", "package": digest})
    a, b = make_nodes(2, eligible=True)
    for _ in range(3):
        a.sync(user_code=True, gang_network=True)
        b.sync(user_code=True, gang_network=False)
    assert a.ranks() == [] and b.ranks() == [], "a gang forms all-or-nothing"
    for _ in range(3):
        b.sync(user_code=True, gang_network=True)
        a.sync(user_code=True, gang_network=True)
    assert len(a.ranks()) + len(b.ranks()) == 2


def test_catalog_gangs_are_unchanged_and_need_no_flag(app, client, student_headers, make_nodes):
    _tune(app, gang_allow_catalog=True)
    _gang(client, student_headers, {"kind": "cpu", "total_units": 10})
    a, b = make_nodes(2)
    _settle(a, b, user_code=False)  # no gang_network anywhere on the wire
    assert len(a.ranks()) == 1 and len(b.ranks()) == 1
    for rank in a.ranks() + b.ranks():
        assert rank["spec"].get("package") in (None, "")


def test_a_claimed_package_rank_is_held_back_from_a_node_that_lost_gang_networking(
    app, client, student_headers, make_nodes
):
    digest = _upload_package(client, student_headers)
    _tune(app, user_code_enabled=True)
    _gang(client, student_headers, {"kind": "cpu", "package": digest})
    a, b = make_nodes(2, eligible=True)
    a.sync(user_code=True, gang_network=True)
    b.sync(user_code=True, gang_network=True)  # forms; a's rank waits for a's next sync
    a.sync(user_code=True, gang_network=False)
    assert a.ranks() == [], "delivery re-checks gang networking like user code"
    a.sync(user_code=True, gang_network=True)
    assert len(a.ranks()) == 1


def test_a_package_gang_reserves_no_slot_while_too_few_nodes_offer_gang_networking(
    app, client, student_headers, make_nodes
):
    from sqlalchemy import func, select

    from udcs_controller.jobs.models import GangOffer

    digest = _upload_package(client, student_headers)
    _tune(app, user_code_enabled=True)
    _gang(client, student_headers, {"kind": "cpu", "package": digest})
    a, b = make_nodes(2, eligible=True)
    b.sync(user_code=True, gang_network=False)  # the latest advertisement of b: none
    assert a.sync(user_code=True, gang_network=True)["assignments"] == []
    with app.state.sessionmaker() as db:
        assert db.scalar(select(func.count()).select_from(GangOffer)) == 0


def test_a_capacity_with_the_flag_is_accepted_and_without_it_is_unchanged_on_the_wire():
    from udcs_shared.jobs import NodeJobCapacity

    base = dict(accept=True, slots=1, kinds=["cpu"], memory_available_mb=1)
    assert "gang_network" not in NodeJobCapacity(**base).model_dump(mode="json")
    assert NodeJobCapacity(**base, gang_network=True).model_dump(mode="json")["gang_network"]
