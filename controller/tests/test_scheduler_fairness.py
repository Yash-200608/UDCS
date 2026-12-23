"""Fair share must hold even when one owner has far more queued work than the scheduler
reads in one sync (M6 review: a 1000-task array used to fill the whole candidate window,
so nobody else's job was even seen until the array drained)."""

from __future__ import annotations

from udcs_shared.agent_api import PROTOCOL_VERSION

API = "/api/v1"


def _sync(client, headers, *, slots=2, kinds=("cpu",), reports=()):
    response = client.post(
        f"{API}/agent/jobs/sync",
        headers=headers,
        json={
            "protocol_version": PROTOCOL_VERSION,
            "reports": list(reports),
            "capacity": {
                "accept": True,
                "slots": slots,
                "kinds": list(kinds),
                "memory_available_mb": 8192,
            },
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def _array(client, headers, tasks, units=5):
    response = client.post(
        f"{API}/job-groups",
        headers=headers,
        json={
            "name": "big",
            "mode": "array",
            "tasks": tasks,
            "template": {"kind": "cpu", "total_units": units},
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def _job(client, headers, **body):
    response = client.post(
        f"{API}/jobs", headers=headers, json={"kind": "cpu", "total_units": 5, **body}
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_a_huge_array_does_not_hide_another_users_job(
    client, make_user, login, enroll, inventory_factory, clock
):
    make_user("alice")
    make_user("bob")
    alice, bob = login("alice"), login("bob")
    _array(client, alice, 1000)  # far more than one sync reads
    clock.advance(seconds=5)
    bob_job = _job(client, bob)  # submitted last, behind 1000 queued tasks
    node = enroll(inventory_factory(hostname="n1"))[1]

    picked = [a["job_id"] for a in _sync(client, node, slots=2)["assignments"]]
    # Alice queued first and both have nothing running: her first task goes first. Then
    # she has one running and Bob none, so Bob's job comes next, not Alice's second task.
    assert len(picked) == 2
    assert bob_job["id"] in picked


def test_bob_is_served_on_the_next_sync_of_another_node(
    client, make_user, login, enroll, inventory_factory, clock
):
    make_user("alice")
    make_user("bob")
    alice, bob = login("alice"), login("bob")
    _array(client, alice, 600)
    _array(client, alice, 400)
    clock.advance(seconds=5)
    bob_job = _job(client, bob)
    a = enroll(inventory_factory(hostname="na"))[1]
    b = enroll(inventory_factory(hostname="nb"))[1]
    first = [x["job_id"] for x in _sync(client, a, slots=1)["assignments"]]
    second = [x["job_id"] for x in _sync(client, b, slots=1)["assignments"]]
    assert bob_job["id"] not in first  # tie on running count: the older queue goes first
    assert second == [bob_job["id"]]


def test_priority_still_beats_fair_share(
    client, make_user, login, admin_headers, enroll, inventory_factory, clock
):
    make_user("alice")
    alice = login("alice")
    _array(client, alice, 300)
    clock.advance(seconds=1)
    # Submitted after 300 queued tasks of Alice's, but priority comes first, even before
    # the running count: the admin gets all three slots although that makes 3 against 0.
    urgent = []
    for _ in range(3):
        urgent.append(_job(client, admin_headers, priority=9))
        clock.advance(seconds=1)
    node = enroll(inventory_factory(hostname="n1"))[1]
    picked = [a["job_id"] for a in _sync(client, node, slots=3)["assignments"]]
    assert picked == [j["id"] for j in urgent]


def test_one_sync_interleaves_owners_with_equal_priority(
    client, make_user, login, enroll, inventory_factory, clock
):
    """Within one sync the running count is updated after every pick, so owners with
    equal priority alternate instead of the oldest queue taking every slot."""
    owner_of: dict[str, str] = {}
    for name in ("alice", "bob", "carol"):
        make_user(name)
        headers = login(name)
        group = _array(client, headers, 250)
        tasks = client.get(f"{API}/job-groups/{group['id']}/tasks", headers=headers).json()
        owner_of.update({t["id"]: name for t in tasks})
        clock.advance(seconds=1)
    node = enroll(inventory_factory(hostname="n1"))[1]
    picked = [owner_of[a["job_id"]] for a in _sync(client, node, slots=6)["assignments"]]
    assert picked == ["alice", "bob", "carol", "alice", "bob", "carol"]
