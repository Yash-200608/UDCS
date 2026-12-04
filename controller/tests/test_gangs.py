"""Gangs (ADR 0005 section 2, M6b): offers, all-or-nothing formation, delivery, abort.

Nodes are fake agents talking to the real API, each from its own client address, so
the rendezvous addresses are the ones the controller observed. Catalog gangs are
enabled with the test/demo setting `gang_allow_catalog`; package gangs (the real use)
are covered at the end with user code switched on in memory, as test_packages does.
"""

from __future__ import annotations

import hashlib
import os
import threading
import uuid
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, select
from sqlalchemy.exc import OperationalError

from udcs_controller.jobs import service
from udcs_controller.jobs.models import Job, JobGroup
from udcs_controller.nodes.models import Node
from udcs_shared.agent_api import PROTOCOL_VERSION
from udcs_shared.jobs import (
    JobState,
    JobSyncRequest,
    NodeJobCapacity,
    expected_checksum,
)
from udcs_shared.protection import WorkloadClass

API = "/api/v1"
RTX_3060 = (("NVIDIA GeForce RTX 3060", 12 * 2**30, "8.6"),)
RTX_4090 = (("NVIDIA GeForce RTX 4090", 24 * 2**30, "8.9"),)


def _tune(app, **changes):
    app.state.settings = app.state.settings.model_copy(update=changes)


class FakeNode:
    """An agent that remembers what it was given and reports it back on every sync."""

    def __init__(self, app, body, headers, ip):
        self.id = body["node_id"]
        self.headers = headers
        self.ip = ip
        self.app = app
        self.http = TestClient(app, client=(ip, 50000))
        self.held: dict[str, dict] = {}

    @staticmethod
    def report(assignment, state="running", **extra):
        line = {
            "job_id": assignment["job_id"],
            "attempt": assignment["attempt"],
            "state": state,
            "units_done": 1 if state == "running" else 0,
        }
        if assignment.get("gang"):
            line["gang_attempt"] = assignment["gang"]["gang_attempt"]
        line.update(extra)
        return line

    def capacity(
        self,
        *,
        slots=1,
        kinds=("cpu",),
        accept=True,
        user_code=False,
        memory=8192,
        gang_network=None,
    ):
        # M6c: a package gang rank also needs the node's gang network. These fake nodes
        # offer it whenever they offer user code, unless a test says otherwise.
        gang_network = user_code if gang_network is None else gang_network
        capacity = {
            "accept": accept,
            "slots": slots,
            "kinds": list(kinds),
            "memory_available_mb": memory,
            "user_code": user_code,
            "python": "3.12" if user_code else None,
            "platform": "win_amd64" if user_code else None,
        }
        if gang_network:
            capacity["gang_network"] = True
        return capacity

    def sync(self, reports=None, **capacity):
        # A live agent also heartbeats (gangs count only recently seen nodes as hosts).
        with self.app.state.sessionmaker() as db:
            db.get(Node, uuid.UUID(self.id)).last_heartbeat_at = self.app.state.clock()
            db.commit()
        if reports is None:
            reports = [self.report(a) for a in self.held.values()]
        response = self.http.post(
            f"{API}/agent/jobs/sync",
            headers=self.headers,
            json={
                "protocol_version": PROTOCOL_VERSION,
                "reports": reports,
                "capacity": self.capacity(**capacity),
            },
        )
        assert response.status_code == 200, response.text
        data = response.json()
        for job_id in data["cancel"] + data["acknowledged"]:
            self.held.pop(job_id, None)
        for assignment in data["assignments"]:
            self.held[assignment["job_id"]] = assignment
        return data

    def ranks(self):
        return [a for a in self.held.values() if a.get("gang")]


@pytest.fixture
def catalog_gangs(app):
    _tune(app, gang_allow_catalog=True)


@pytest.fixture
def make_nodes(app, enroll, inventory_factory):
    counter = iter(range(1, 250))

    def _make(count, *, gpus=RTX_3060, **inventory):
        made = []
        for _ in range(count):
            i = next(counter)
            body, headers, _inv = enroll(
                inventory_factory(hostname=f"gang-{i}", gpus=gpus, **inventory)
            )
            made.append(FakeNode(app, body, headers, f"10.0.0.{i}"))
        return made

    return _make


@pytest.fixture
def make_gang(client, student_headers):
    def _make(tasks=2, *, kind="cpu", units=10, headers=None, expect=201, **extra):
        body = {
            "name": "ddp",
            "mode": "gang",
            "tasks": tasks,
            "template": {"kind": kind, "total_units": units},
            **extra,
        }
        response = client.post(f"{API}/job-groups", headers=headers or student_headers, json=body)
        assert response.status_code == expect, response.text
        return response.json()

    return _make


def _group(client, headers, group_id):
    response = client.get(f"{API}/job-groups/{group_id}", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def _tasks(client, headers, group_id):
    return client.get(f"{API}/job-groups/{group_id}/tasks", headers=headers).json()


def _messages(client, headers, job_id):
    return [x["message"] for x in client.get(f"{API}/jobs/{job_id}/logs", headers=headers).json()]


def _ok(assignment, units=10):
    result = {"units": units, "checksum": str(expected_checksum(units))}
    return FakeNode.report(assignment, "completed", units_done=units, result=result)


def _form(nodes):
    """Every node offers, then every node syncs again to collect its rank."""
    for node in nodes:
        node.sync()
    for node in nodes:
        node.sync()
    return [rank for node in nodes for rank in node.ranks()]


# -- submission ------------------------------------------------------------------------------


def test_catalog_gangs_are_a_test_setting_only(client, student_headers, make_gang):
    response = make_gang(2, expect=422)
    assert "gang" in response["detail"]


@pytest.mark.parametrize("tasks", [1, 17])
def test_gang_size_is_bounded(catalog_gangs, make_gang, tasks):
    make_gang(tasks, expect=422)


def test_gangs_have_no_max_failures(catalog_gangs, make_gang):
    response = make_gang(2, max_failures=0, expect=422)
    assert "max_failures" in response["detail"]


def test_a_new_gang_is_waiting_for_offers(client, student_headers, catalog_gangs, make_gang):
    created = make_gang(3)
    assert created["mode"] == "gang" and created["state"] == "queued"
    gang = created["gang"]
    assert gang["phase"] == "waiting" and gang["gang_attempt"] == 0 and gang["offers"] == 0
    assert gang["world_size"] == 3 and gang["gang_requeues"] == 0
    assert [r["rank"] for r in gang["ranks"]] == [0, 1, 2]
    assert all(r["state"] == "queued" for r in gang["ranks"])
    arrays = client.post(
        f"{API}/job-groups",
        headers=student_headers,
        json={
            "name": "a",
            "mode": "array",
            "tasks": 2,
            "template": {"kind": "cpu", "total_units": 1},
        },
    ).json()
    assert arrays["gang"] is None


# -- formation ------------------------------------------------------------------------------


def test_gang_forms_only_with_n_distinct_eligible_nodes(
    client, student_headers, catalog_gangs, make_gang, make_nodes
):
    group = make_gang(3)
    a, b, c = make_nodes(3)
    assert a.sync()["assignments"] == [] and a.sync()["assignments"] == []  # one node, twice
    assert _group(client, student_headers, group["id"])["gang"]["offers"] == 1
    assert b.sync()["assignments"] == []
    tasks = _tasks(client, student_headers, group["id"])
    assert all(t["state"] == "queued" and t["attempt"] == 0 for t in tasks)

    [mine] = c.sync()["assignments"]  # the third distinct node completes the gang
    gang = mine["gang"]
    assert gang["rank"] == 0 and gang["world_size"] == 3 and gang["gang_attempt"] == 1
    assert gang["master_addr"] == c.ip and gang["peers"][0] == c.ip
    assert set(gang["peers"]) == {a.ip, b.ip, c.ip}
    assert mine["spec"]["task_index"] == 0 and mine["spec"]["task_count"] == 3

    # The others receive their ranks on their next sync, with the same rendezvous.
    [ra] = a.sync()["assignments"]
    [rb] = b.sync()["assignments"]
    for rank, node in ((ra, a), (rb, b)):
        assert rank["gang"]["peers"] == gang["peers"]
        assert rank["gang"]["master_addr"] == c.ip
        assert rank["gang"]["master_port"] == gang["master_port"]
        assert gang["peers"][rank["gang"]["rank"]] == node.ip
    assert {ra["gang"]["rank"], rb["gang"]["rank"]} == {1, 2}

    status = _group(client, student_headers, group["id"])
    assert status["state"] == "running" and status["gang"]["phase"] == "forming"
    assert status["gang"]["offers"] == 0  # consumed
    for node in (a, b, c):
        node.sync()  # every rank reported: delivered
    status = _group(client, student_headers, group["id"])
    assert all(r["delivered"] for r in status["gang"]["ranks"])
    assert status["counts"]["running"] == 3 and status["gang"]["phase"] == "running"
    assert {t["attempt"] for t in _tasks(client, student_headers, group["id"])} == {1}


def test_no_partial_claim_when_fewer_nodes_offer(
    client, student_headers, catalog_gangs, make_gang, make_nodes, clock
):
    group = make_gang(3)
    a, b, c = make_nodes(3)
    for _ in range(3):
        a.sync()
        b.sync()
        # c cannot run the rank (no cpu class offered), so its sync is not an offer
        c.sync(kinds=("disk",))
        clock.advance(seconds=5)
    tasks = _tasks(client, student_headers, group["id"])
    assert all(t["state"] == "queued" and t["attempt"] == 0 for t in tasks)
    assert _group(client, student_headers, group["id"])["gang"]["offers"] == 2


def test_offers_expire(client, student_headers, catalog_gangs, make_gang, make_nodes, clock, app):
    group = make_gang(2)
    a, b = make_nodes(2)
    a.sync()
    clock.advance(seconds=app.state.settings.gang_offer_seconds + 1)
    assert _group(client, student_headers, group["id"])["gang"]["offers"] == 0
    assert b.sync()["assignments"] == []  # a's offer is stale: no gang
    assert [x["gang"]["rank"] for x in a.sync()["assignments"]] == [0]  # both fresh now


def test_gpu_gangs_need_the_same_gpu_model(
    client, student_headers, catalog_gangs, make_gang, make_nodes
):
    group = make_gang(2, kind="gpu")
    [a] = make_nodes(1, gpus=RTX_3060)
    [b] = make_nodes(1, gpus=RTX_4090)
    [c] = make_nodes(1, gpus=RTX_3060)
    a.sync(kinds=("cpu", "gpu"))
    assert b.sync(kinds=("cpu", "gpu"))["assignments"] == []  # different model
    assert len(c.sync(kinds=("cpu", "gpu"))["assignments"]) == 1
    a.sync(kinds=("cpu", "gpu"))
    b.sync(kinds=("cpu", "gpu"))
    assert len(a.ranks()) == 1 and len(c.ranks()) == 1 and b.ranks() == []
    status = _group(client, student_headers, group["id"])
    assert status["gang"]["gang_attempt"] == 1


def test_a_node_without_a_gpu_never_offers_for_a_gpu_gang(
    client, student_headers, catalog_gangs, make_gang, make_nodes
):
    group = make_gang(2, kind="gpu")
    a, b = make_nodes(2, gpus=())
    a.sync(kinds=("cpu", "gpu"))
    b.sync(kinds=("cpu", "gpu"))
    assert _group(client, student_headers, group["id"])["gang"]["offers"] == 0


def test_a_node_with_an_active_rank_of_another_gang_never_hosts_a_second_gang(
    client, student_headers, catalog_gangs, make_gang, make_nodes
):
    """N1: ranks of two gangs on one node would share a network identity across tenants."""
    gangs = {g["id"]: g for g in (make_gang(2), make_gang(2))}
    a, b = make_nodes(2)
    for _ in range(4):  # both nodes have a free slot all along
        a.sync(slots=2)
        b.sync(slots=2)
    # Both gangs were queued at the same instant, so which one forms first is a tie; the
    # property is that only one of them occupies these nodes.
    placed = [r["gang"]["group_id"] for r in a.ranks() + b.ranks()]
    assert len(placed) == 2 and len(set(placed)) == 1, placed
    first = gangs[placed[0]]
    second = next(g for gid, g in gangs.items() if gid != placed[0])
    assert _group(client, student_headers, second["id"])["gang"]["offers"] == 0
    assert _group(client, student_headers, second["id"])["state"] == "queued"

    c, d = make_nodes(2)  # other nodes host the second gang meanwhile
    for _ in range(3):
        c.sync(slots=2)
        d.sync(slots=2)
    assert {r["gang"]["group_id"] for r in c.ranks() + d.ranks()} == {second["id"]}
    assert len(a.ranks()) == 1 and len(b.ranks()) == 1

    [ra], [rb] = a.ranks(), b.ranks()  # once the first gang has ended its nodes are free again
    a.sync([_ok(ra)], slots=2)
    b.sync([_ok(rb)], slots=2)
    assert _group(client, student_headers, first["id"])["state"] == "succeeded"
    third = make_gang(2)
    for _ in range(3):
        a.sync(slots=2)
        b.sync(slots=2)
    assert {r["gang"]["group_id"] for r in a.ranks() + b.ranks()} == {third["id"]}


def test_a_running_gang_counts_once_per_rank_for_fair_share(
    client, make_user, login, catalog_gangs, make_gang, make_nodes, clock
):
    make_user("alice")
    make_user("bob")
    alice, bob = login("alice"), login("bob")
    make_gang(3, headers=alice)
    nodes = make_nodes(4)
    _form(nodes[:3])
    clock.advance(seconds=1)
    alice_job = client.post(
        f"{API}/jobs", headers=alice, json={"kind": "cpu", "total_units": 1}
    ).json()
    clock.advance(seconds=1)
    bob_job = client.post(f"{API}/jobs", headers=bob, json={"kind": "cpu", "total_units": 1}).json()
    [picked] = nodes[3].sync()["assignments"]
    assert picked["job_id"] == bob_job["id"] != alice_job["id"]  # alice has 3 running


# -- delivery ------------------------------------------------------------------------------


def test_an_undelivered_rank_is_not_requeued_but_the_gang_is_released_after_the_timeout(
    client, student_headers, catalog_gangs, make_gang, make_nodes, clock, app
):
    group = make_gang(2)
    a, b = make_nodes(2)
    a.sync()
    [rank0] = b.sync()["assignments"]  # formed; a has not been told yet
    clock.advance(seconds=20)
    b.sync()  # b reports its rank; a's rank is undelivered, which is not "lost"
    status = _group(client, student_headers, group["id"])
    assert status["counts"]["assigned"] + status["counts"]["running"] == 2
    assert [r["delivered"] for r in status["gang"]["ranks"]] == [True, False]

    clock.advance(seconds=app.state.settings.gang_formation_timeout_seconds)
    response = b.sync()
    assert rank0["job_id"] in response["cancel"]  # released: b must stop its rank
    status = _group(client, student_headers, group["id"])
    assert status["state"] == "queued" and status["gang"]["phase"] == "waiting"
    assert status["gang"]["gang_requeues"] == 0  # a release is not a failure
    tasks = _tasks(client, student_headers, group["id"])
    assert all(t["state"] == "queued" and t["failures"] == 0 for t in tasks)
    assert any("released" in m for m in _messages(client, student_headers, tasks[1]["id"]))

    # It forms again later, with a new gang attempt.
    _form([a, b])
    assert {r["gang"]["gang_attempt"] for r in a.ranks() + b.ranks()} == {2}


# -- abort and requeue ------------------------------------------------------------------------


def test_an_infrastructure_failure_requeues_the_whole_gang(
    client, student_headers, catalog_gangs, make_gang, make_nodes
):
    group = make_gang(2)
    a, b = make_nodes(2)
    _form([a, b])
    a.sync()
    b.sync()  # both delivered and running
    [ra] = a.ranks()
    [rb] = b.ranks()
    response = a.sync([FakeNode.report(ra, "failed", error="node crashed")])
    assert ra["job_id"] in response["acknowledged"]
    status = _group(client, student_headers, group["id"])
    assert status["state"] == "queued" and status["gang"]["gang_requeues"] == 1
    assert status["counts"]["queued"] == 2
    assert rb["job_id"] in b.sync()["cancel"]  # the healthy rank is stopped

    _form([a, b])
    ranks = a.ranks() + b.ranks()
    assert {r["gang"]["gang_attempt"] for r in ranks} == {2}
    assert {r["attempt"] for r in ranks} == {2}  # per-job fencing increased too


def test_a_report_for_an_older_gang_attempt_is_cancelled(
    client, student_headers, catalog_gangs, make_gang, make_nodes
):
    make_gang(2)
    a, b = make_nodes(2)
    _form([a, b])
    [ra] = a.ranks()
    a.sync([FakeNode.report(ra, "failed", error="driver reset")])  # gang attempt 1 aborted
    b.sync()
    _form([a, b])
    [ra] = a.ranks()
    assert ra["gang"]["gang_attempt"] == 2
    # The job attempt is current, but the gang attempt is the aborted one: stale.
    stale = FakeNode.report(ra, gang_attempt=1, units_done=7)
    assert ra["job_id"] in a.sync([stale])["cancel"]
    job = client.get(f"{API}/jobs/{ra['job_id']}", headers=student_headers).json()
    assert job["units_done"] == 1  # as last reported for gang attempt 2; 7 was ignored


def test_the_requeue_cap_fails_the_group(
    client, student_headers, catalog_gangs, make_gang, make_nodes, app
):
    _tune(app, gang_max_requeues=1)
    group = make_gang(2)
    a, b = make_nodes(2)
    for _ in range(2):
        _form([a, b])
        [ra] = a.ranks()
        a.sync([FakeNode.report(ra, "failed", error="lost GPU")])
        b.sync()
    status = _group(client, student_headers, group["id"])
    assert status["state"] == "failed" and status["gang"]["gang_requeues"] == 2
    states = sorted(t["state"] for t in _tasks(client, student_headers, group["id"]))
    assert states == ["cancelled", "failed"]
    failed = next(t for t in _tasks(client, student_headers, group["id"]) if t["state"] == "failed")
    assert "requeued too often" in failed["error"]


@pytest.mark.parametrize("how", ["evicted", "lost", "lease"])
def test_a_stopped_rank_requeues_the_gang(
    client, student_headers, catalog_gangs, make_gang, make_nodes, clock, app, how
):
    group = make_gang(2)
    a, b = make_nodes(2)
    _form([a, b])
    a.sync()
    b.sync()
    [ra] = a.ranks()
    if how == "evicted":
        assert ra["job_id"] in a.sync([FakeNode.report(ra, "evicted")])["cancel"]
    elif how == "lost":
        a.sync([])  # the node no longer reports its delivered rank
    else:
        clock.advance(seconds=app.state.settings.job_lease_seconds + 1)
        b.sync()  # b renews its own lease; a's has expired
    status = _group(client, student_headers, group["id"])
    assert status["state"] == "queued" and status["gang"]["gang_requeues"] == 1
    assert status["counts"]["queued"] == 2


def test_the_group_succeeds_only_when_every_rank_succeeds_in_one_attempt(
    client, student_headers, catalog_gangs, make_gang, make_nodes
):
    group = make_gang(2, units=10)
    a, b = make_nodes(2)
    _form([a, b])
    [ra] = a.ranks()
    [rb] = b.ranks()
    a.sync([_ok(ra)])  # rank on a finished...
    assert _group(client, student_headers, group["id"])["state"] == "running"
    b.sync([FakeNode.report(rb, "failed", error="nic reset")])  # ...but b's failed
    tasks = _tasks(client, student_headers, group["id"])
    assert all(t["state"] == "queued" for t in tasks)  # the finished rank runs again too

    _form([a, b])
    [ra] = a.ranks()
    [rb] = b.ranks()
    a.sync([_ok(ra)])
    b.sync([_ok(rb)])
    status = _group(client, student_headers, group["id"])
    assert status["state"] == "succeeded" and status["gang"]["gang_attempt"] == 2
    assert status["gang"]["phase"] == "finished"


def test_cancelling_one_rank_cancels_the_gang(
    client, student_headers, catalog_gangs, make_gang, make_nodes
):
    group = make_gang(2)
    a, b = make_nodes(2)
    _form([a, b])
    [ra] = a.ranks()
    response = client.post(f"{API}/jobs/{ra['job_id']}/cancel", headers=student_headers)
    assert response.status_code == 200, response.text
    status = _group(client, student_headers, group["id"])
    assert status["state"] == "cancelled" and status["counts"]["cancelled"] == 2
    [rb] = b.ranks()
    assert rb["job_id"] in b.sync()["cancel"]


def test_rendezvous_details_are_for_managers(
    client, student_headers, admin_headers, catalog_gangs, make_gang, make_nodes
):
    group = make_gang(2)
    a, b = make_nodes(2)
    _form([a, b])
    own = _group(client, student_headers, group["id"])["gang"]["ranks"]
    assert all(r["node_id"] is None and r["address"] is None for r in own)
    assert all(r["port"] == 29500 for r in own)
    managed = _group(client, admin_headers, group["id"])["gang"]["ranks"]
    assert {r["address"] for r in managed} == {a.ip, b.ip}


def test_a_node_whose_address_is_not_an_ip_never_offers(
    app, enroll, inventory_factory, client, student_headers, catalog_gangs, make_gang
):
    group = make_gang(2)
    body, headers, _ = enroll(inventory_factory(hostname="named"))
    named = FakeNode(app, body, headers, "testclient")  # not an address peers can dial
    named.sync()
    assert _group(client, student_headers, group["id"])["gang"]["offers"] == 0


# -- package gangs (the real use: DDP) ---------------------------------------------------------


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _upload_package(client, headers) -> str:
    main = b"import os\nprint(os.environ['RANK'])\n"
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


@pytest.fixture
def eligible_nodes(app, make_nodes):
    from udcs_controller.nodes.service import node_image

    def _make(count):
        nodes = make_nodes(count, appcontainer=True)
        with app.state.sessionmaker() as db:
            for fake in nodes:
                node = db.get(Node, uuid.UUID(fake.id))
                node.user_code_allowed = True
                node.user_code_image = node_image(node)
            db.commit()
        return nodes

    return _make


def _package_gang(client, headers, digest, tasks=2, expect=201):
    response = client.post(
        f"{API}/job-groups",
        headers=headers,
        json={
            "name": "ddp",
            "mode": "gang",
            "tasks": tasks,
            "template": {"kind": "cpu", "package": digest},
        },
    )
    assert response.status_code == expect, response.text
    return response.json()


def test_package_gangs_need_user_code(app, client, student_headers):
    digest = _upload_package(client, student_headers)
    _package_gang(client, student_headers, digest, expect=403)


def test_a_workload_failure_fails_the_whole_gang(app, client, student_headers, eligible_nodes):
    digest = _upload_package(client, student_headers)
    _tune(app, user_code_enabled=True)
    group = _package_gang(client, student_headers, digest)
    a, b = eligible_nodes(2)
    assert a.sync()["assignments"] == []  # no user code offered: not eligible
    a.sync(user_code=True)
    b.sync(user_code=True)  # b has now advertised gang networking too
    a.sync(user_code=True)  # offers; forms the gang with b's offer
    b.sync(user_code=True)
    [ra] = a.ranks()
    [rb] = b.ranks()
    assert ra["spec"]["package"] == digest and ra["gang"]["world_size"] == 2
    b.sync([FakeNode.report(rb, "failed", failure="workload", error="exited with code 1")])
    status = _group(client, student_headers, group["id"])
    assert status["state"] == "failed" and status["gang"]["gang_requeues"] == 0
    states = {t["task_index"]: t["state"] for t in _tasks(client, student_headers, group["id"])}
    assert states[rb["gang"]["rank"]] == "failed" and states[ra["gang"]["rank"]] == "cancelled"
    assert ra["job_id"] in a.sync(user_code=True)["cancel"]


# -- concurrency ---------------------------------------------------------------------------


def _capacity_request() -> JobSyncRequest:
    return JobSyncRequest(
        protocol_version=PROTOCOL_VERSION,
        reports=[],
        capacity=NodeJobCapacity(
            accept=True, slots=1, kinds=[WorkloadClass.CPU], memory_available_mb=8192
        ),
    )


def _service_sync(app, node_id: str, address: str):
    with app.state.sessionmaker() as db:
        response = service.sync_node_jobs(
            db,
            db.get(Node, uuid.UUID(node_id)),
            _capacity_request(),
            now=datetime.now(UTC),
            settings=app.state.settings,
            controller_started_at=app.state.started_at,
            address=address,
        )
        db.commit()
        return response


def _race(app, nodes, *, retry_locked: bool):
    """Every node syncs at once from its own thread and session. On SQLite a writer can
    get "database is locked"; the agent retries a failed sync, so this does too."""
    start = threading.Barrier(len(nodes), timeout=15)
    errors: list[BaseException] = []
    with app.state.sessionmaker() as db:  # the threads use the wall clock: all recently seen
        for fake in nodes:
            db.get(Node, uuid.UUID(fake.id)).last_heartbeat_at = datetime.now(UTC)
        db.commit()

    def run(fake):
        try:
            start.wait()
            for _ in range(20):
                try:
                    _service_sync(app, fake.id, fake.ip)
                    return
                except OperationalError as exc:
                    if not (retry_locked and "locked" in str(exc)):
                        raise
        except BaseException as exc:  # noqa: BLE001 -- re-raised in the main thread
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(n,)) for n in nodes]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert not any(t.is_alive() for t in threads), "a sync hung (deadlock?)"
    if errors:
        raise errors[0]


def _assert_one_clean_formation(app, group_id, nodes):
    with app.state.sessionmaker() as db:
        group = db.get(JobGroup, uuid.UUID(group_id))
        ranks = db.scalars(
            select(Job).where(Job.group_id == group.id).order_by(Job.task_index)
        ).all()
        assert group.gang_attempt == 1, "formed more than once (or not at all)"
        assert all(r.state == JobState.ASSIGNED and r.attempt == 1 for r in ranks)
        assert len({r.node_id for r in ranks}) == len(ranks) == len(nodes)
        assert {str(r.node_id) for r in ranks} == {n.id for n in nodes}


@pytest.mark.parametrize("round_", range(5))
def test_two_nodes_syncing_at_once_form_the_gang_exactly_once(
    app, catalog_gangs, make_gang, make_nodes, round_
):
    """SQLite serializes writers, so this checks the outcome under every interleaving the
    threads happen to produce (and that nothing deadlocks), not row-lock behaviour."""
    group = make_gang(2)
    nodes = make_nodes(2)
    _race(app, nodes, retry_locked=True)  # both offer; whichever is second forms it
    _race(app, nodes, retry_locked=True)  # (or forms it now, if both were first)
    _assert_one_clean_formation(app, group["id"], nodes)


@pytest.mark.skipif(
    not os.environ.get("UDCS_TEST_DATABASE_URL", "").startswith("postgresql"),
    reason="needs PostgreSQL (SQLite serializes writers, so there is nothing to race)",
)
@pytest.mark.parametrize("round_", range(int(os.environ.get("UDCS_RACE_ROUNDS", "5"))))
def test_postgres_many_nodes_race_for_one_gang(app, catalog_gangs, make_gang, make_nodes, round_):
    """Real row locks: every node's transaction is held at the offer insert until all
    have arrived, so all are open and none has formed the gang yet."""
    group = make_gang(3)
    nodes = make_nodes(6)
    barrier = threading.Barrier(len(nodes), timeout=15)

    def hook(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith("INSERT INTO GANG_OFFERS"):
            barrier.wait()

    engine = app.state.engine
    event.listen(engine, "before_cursor_execute", hook)
    try:
        _race(app, nodes, retry_locked=False)
    finally:
        event.remove(engine, "before_cursor_execute", hook)

    def check(*, formed: bool | None):
        with app.state.sessionmaker() as db:
            group_row = db.get(JobGroup, uuid.UUID(group["id"]))
            ranks = db.scalars(select(Job).where(Job.group_id == group_row.id)).all()
            assert group_row.gang_attempt <= 1, "formed twice"
            claimed = [r for r in ranks if r.state == JobState.ASSIGNED]
            assert len(claimed) in (0, 3), "partial claim"
            assert len({r.node_id for r in claimed}) == len(claimed)
            if formed is not None:
                assert bool(claimed) == formed

    check(formed=None)
    # Every offer is committed now. All nodes sync again at once: they contend for the
    # group lock (SKIP LOCKED) and for each other's offer rows; one forms the gang.
    for _ in range(3):
        _race(app, nodes, retry_locked=False)
        check(formed=None)
    check(formed=True)


# -- review and security fixes (M6b/M6c review) -------------------------------------------------


def _plain_job(client, headers, **template):
    body = {"kind": "cpu", "total_units": 10, **template}
    response = client.post(f"{API}/jobs", headers=headers, json=body)
    assert response.status_code == 201, response.text
    return response.json()


def _offer_count(app):
    from sqlalchemy import func

    from udcs_controller.jobs.models import GangOffer

    with app.state.sessionmaker() as db:
        return db.scalar(select(func.count()).select_from(GangOffer))


def test_a_gang_that_cannot_form_reserves_no_slot(
    app, client, student_headers, catalog_gangs, make_gang, make_nodes
):
    """Two GPU nodes exist but of different models: a GPU gang can never form, so the node
    that would offer keeps its slot for ordinary work."""
    make_gang(2, kind="gpu")
    [a] = make_nodes(1, gpus=RTX_3060)
    make_nodes(1, gpus=RTX_4090)
    job = _plain_job(client, student_headers)
    [assigned] = a.sync(kinds=("cpu", "gpu"))["assignments"]
    assert assigned["job_id"] == job["id"] and not assigned.get("gang")
    assert _offer_count(app) == 0


def test_a_gang_is_chosen_among_those_that_can_form(
    app, client, student_headers, admin_headers, catalog_gangs, make_gang, make_nodes
):
    """More unformable gangs of one owner than the consideration window cannot hide the
    formable gang of another owner."""
    _tune(app, max_queued_gangs_per_user=40)
    for _ in range(36):
        make_gang(16)  # the pool has two nodes
    wanted = make_gang(2, headers=admin_headers)
    a, b = make_nodes(2)
    _form([a, b])
    assert len(a.ranks()) == 1 and len(b.ranks()) == 1
    assert _group(client, admin_headers, wanted["id"])["state"] == "running"


def test_queued_gangs_per_owner_are_capped(app, student_headers, catalog_gangs, make_gang):
    for _ in range(4):
        make_gang(2)
    assert "gang" in make_gang(2, expect=429)["detail"]
    _tune(app, max_queued_gangs_per_user=5)
    make_gang(2)


def _package_gang_on(app, client, headers, eligible_nodes, addresses):
    """A 2-rank package gang offered by two eligible nodes at the given addresses."""
    digest = _upload_package(client, headers)
    _tune(app, user_code_enabled=True)
    group = _package_gang(client, headers, digest)
    a, b = eligible_nodes(2)
    for node, address in zip((a, b), addresses, strict=True):
        if address is not None:
            node.http = TestClient(app, client=(address, 50001))
    for _ in range(3):
        a.sync(user_code=True)
        b.sync(user_code=True)
    return group, a, b


def test_offers_from_one_address_do_not_form_a_package_gang(
    app, client, student_headers, eligible_nodes
):
    """Package gangs dial each other (M6c): two nodes behind one address cannot both be dialed."""
    group, a, b = _package_gang_on(
        app, client, student_headers, eligible_nodes, ("10.1.0.5", "10.1.0.5")
    )
    assert a.ranks() == [] and b.ranks() == []
    assert _group(client, student_headers, group["id"])["gang"]["gang_attempt"] == 0


@pytest.mark.parametrize("address", ["203.0.113.9", "8.8.8.8", "127.0.0.1", "169.254.1.2"])
def test_offers_from_non_private_addresses_do_not_form_a_package_gang(
    app, client, student_headers, eligible_nodes, address
):
    group, a, b = _package_gang_on(
        app, client, student_headers, eligible_nodes, ("10.1.0.5", address)
    )
    assert a.ranks() == [] and b.ranks() == []
    assert _group(client, student_headers, group["id"])["gang"]["gang_attempt"] == 0


def test_private_ipv6_addresses_form_a_package_gang(app, client, student_headers, eligible_nodes):
    _, a, b = _package_gang_on(
        app, client, student_headers, eligible_nodes, ("fd12:3456::1", "fc00::2")
    )
    assert len(a.ranks()) == 1 and len(b.ranks()) == 1


@pytest.mark.parametrize("addresses", [("127.0.0.1", "127.0.0.1"), ("203.0.113.9", "8.8.8.8")])
def test_catalog_gangs_have_no_address_rule(
    app, client, student_headers, catalog_gangs, make_gang, make_nodes, addresses
):
    """Catalog gangs (test/demo only) open no network and never dial each other, so two
    agents on one PC (one loopback address) can run one: the two-agent e2e test does."""
    make_gang(2)
    a, b = make_nodes(2)
    a.http = TestClient(app, client=(addresses[0], 50001))
    b.http = TestClient(app, client=(addresses[1], 50002))
    _form([a, b])
    assert len(a.ranks()) == 1 and len(b.ranks()) == 1


def test_gang_logs_do_not_carry_node_addresses(
    client, student_headers, catalog_gangs, make_gang, make_nodes
):
    group = make_gang(2)
    a, b = make_nodes(2)
    _form([a, b])
    for task in _tasks(client, student_headers, group["id"]):
        lines = _messages(client, student_headers, task["id"])
        assert any("formed" in line and "rank" in line for line in lines)
        assert not any(node.ip in line for node in (a, b) for line in lines)


def test_gpu_model_is_stored_as_a_fixed_length_digest(app, catalog_gangs, make_gang, make_nodes):
    from udcs_controller.jobs.models import GangOffer

    make_gang(2, kind="gpu")
    long_name = (("NVIDIA " + "X" * 200, 12 * 2**30, "8.6"),)
    a, b = make_nodes(2, gpus=long_name)
    a.sync(kinds=("cpu", "gpu"))
    with app.state.sessionmaker() as db:
        [stored] = db.scalars(select(GangOffer.gpu_model)).all()
    assert stored is not None and len(stored) == 64 and "NVIDIA" not in stored
    assert len(b.sync(kinds=("cpu", "gpu"))["assignments"]) == 1  # same model still matches


def test_unfitting_memory_jobs_do_not_hide_a_fitting_one(
    client, student_headers, make_nodes, clock
):
    for _ in range(18):  # more than one owner's candidate window
        _plain_job(client, student_headers, kind="memory", memory_mb=4096)
        clock.advance(seconds=1)
    small = _plain_job(client, student_headers, kind="memory", memory_mb=16)
    [node] = make_nodes(1)
    [assigned] = node.sync(kinds=("memory",), memory=1024)["assignments"]
    assert assigned["job_id"] == small["id"]


def test_gpu_jobs_come_first_even_behind_a_deep_cpu_queue(
    client, student_headers, make_nodes, clock
):
    for _ in range(20):
        _plain_job(client, student_headers)
        clock.advance(seconds=1)
    wanted = _plain_job(client, student_headers, kind="gpu")
    [node] = make_nodes(1)
    [assigned] = node.sync(kinds=("cpu", "gpu"))["assignments"]
    assert assigned["job_id"] == wanted["id"]


def test_a_gang_released_too_often_fails(
    app, client, student_headers, catalog_gangs, make_gang, make_nodes, clock
):
    _tune(app, gang_max_releases=2)
    group = make_gang(2)
    a, b = make_nodes(2)
    for _ in range(8):
        a.sync()
        b.sync()  # forms; a never collects its rank in time
        clock.advance(seconds=app.state.settings.gang_formation_timeout_seconds + 1)
        a.sync()
        b.sync()
        if _group(client, student_headers, group["id"])["state"] == "failed":
            break
    assert _group(client, student_headers, group["id"])["state"] == "failed"
    first = _tasks(client, student_headers, group["id"])[0]["id"]
    assert any("released too often" in m for m in _messages(client, student_headers, first))
