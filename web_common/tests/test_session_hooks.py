"""`SessionStore.ended_hooks`: called for every way a session leaves the store."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from udcs_web_common.sessions import SessionStore

T0 = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)


def make(**kwargs) -> tuple[SessionStore, list[str]]:
    store = SessionStore(
        idle=timedelta(minutes=30), max_sessions=kwargs.pop("max_sessions", 10), **kwargs
    )
    ended: list[str] = []
    store.ended_hooks.append(lambda s: ended.append(s.user["id"]))
    return store, ended


def add(store: SessionStore, uid: str, at: datetime = T0):
    return store.create("tok", {"id": uid}, at + timedelta(hours=12), at)


def test_drop_expired_and_drain_call_the_hooks():
    store, ended = make()
    a, c = add(store, "a"), add(store, "c", T0 + timedelta(minutes=40))
    add(store, "b")
    store.drop(a.sid)
    assert ended == ["a"]
    store.expired(T0 + timedelta(minutes=45))  # b is idle past 30 minutes, c is not
    assert ended == ["a", "b"]
    store.drain()
    assert ended == ["a", "b", "c"] and c.workspace is None


def test_eviction_calls_the_hook_and_a_failing_hook_does_not_break_the_store():
    store, ended = make(max_sessions=1)
    store.ended_hooks.insert(0, lambda s: 1 / 0)
    add(store, "a")
    add(store, "b")  # evicts a
    assert ended == ["a"] and len(store) == 1
