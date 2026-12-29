"""User-code packaging (ADR 0002): validator, CAS, resumable transfer, pipeline integration.

User code stays disabled. The integration tests switch the controller flag on in
memory to exercise scheduling, staging and outputs. No real node offers user code,
and nothing here executes a package.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import shutil
import threading
import time
import uuid
import zlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from datetime import timedelta
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import event, text

from udcs_agent.packages import (
    ChunkedUploader,
    NodeCache,
    VerificationError,
    collect_outputs,
    fetch_blob,
    stage_package,
)
from udcs_controller.auth.permissions import Role
from udcs_controller.jobs.models import Job
from udcs_controller.packages import service as packages_service
from udcs_controller.packages.models import BlobUpload
from udcs_shared.agent_api import PROTOCOL_VERSION
from udcs_shared.jobs import JobState
from udcs_shared.packages import (
    CHUNK_ENCODING_HEADER,
    CHUNK_RAW_SIZE_HEADER,
    CHUNK_SHA256_HEADER,
    PackageManifest,
    PackagePolicy,
    path_problem,
    policy_problems,
)

API = "/api/v1"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _manifest(**overrides) -> dict:
    body = {
        "schema_version": 1,
        "kind": "package",
        "name": "demo",
        "version": "1.0",
        "files": [{"path": "main.py", "sha256": sha(b"print(1)"), "size": 8}],
        "entry": {"script": "main.py"},
    }
    body.update(overrides)
    return body


# -- validator ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "../evil.py",
        "a/../../evil.py",
        "/etc/passwd",
        "C:/Windows/evil.py",
        "\\\\server\\share\\x",
        "a\\..\\b",
        "file.txt:hidden",  # NTFS alternate data stream
        "CON",
        "nul.txt",
        "a/COM1.log",
        "x.",
        "trailing ",
        " leading",
        "a//b",
        "./a",
        "a/./b",
        "",
        "ctrl\x01char",
        "e\u0301.py",  # not NFC
        "a" * 241,
        ("seg" * 40) + "/x",
    ],
)
def test_unsafe_paths_are_rejected(path):
    assert path_problem(path) is not None
    with pytest.raises(ValidationError):
        PackageManifest.model_validate(
            _manifest(files=[{"path": path, "sha256": sha(b"x"), "size": 1}])
        )


@pytest.mark.parametrize("path", ["main.py", "pkg/sub/mod.py", "COM10.txt", "data/con_fig.json"])
def test_safe_paths_are_accepted(path):
    assert path_problem(path) is None


@pytest.mark.parametrize(
    ("files", "why"),
    [
        (["a.py", "a.py"], "duplicate"),
        (["A.py", "a.py"], "duplicate"),  # one file on Windows
        (["b.py", "a.py"], "sorted"),
        (["lib", "lib/x.py"], "both a file and a directory"),
    ],
)
def test_structural_attacks_are_rejected(files, why):
    entries = [{"path": p, "sha256": sha(p.encode()), "size": 1} for p in files]
    with pytest.raises(ValidationError, match=why):
        PackageManifest.model_validate(_manifest(files=entries, entry={"script": "a.py"}))


@pytest.mark.parametrize(
    ("overrides", "why"),
    [
        ({"schema_version": 2}, "schema_version"),
        ({"surprise": True}, "Extra inputs"),
        ({"entry": None}, "entry script"),
        ({"entry": {"script": "missing.py"}}, "entry script"),
        ({"entry": {"script": "main.sh"}}, "entry script"),
        ({"requirements": [{"name": "numpy", "version": "1.26.4"}]}, "approved environment"),
        ({"requirements": [{"name": "numpy", "version": ">=1"}]}, "exact release"),
        ({"name": "../x"}, "invalid package name"),
        ({"files": [{"path": "main.py", "sha256": "z" * 64, "size": 8}]}, "pattern"),
        ({"files": [{"path": "main.py", "sha256": sha(b"x"), "size": -1}]}, "greater"),
    ],
)
def test_malformed_manifests_are_rejected(overrides, why):
    with pytest.raises(ValidationError, match=why):
        PackageManifest.model_validate(_manifest(**overrides))


def test_environment_and_dataset_rules():
    env = {
        "schema_version": 1,
        "kind": "environment",
        "name": "sci",
        "version": "2026.1",
        "lock": [{"name": "NumPy", "version": "1.26.4"}],
        "platform": "win_amd64",
        "files": [{"path": "site/numpy/__init__.py", "sha256": sha(b"n"), "size": 1}],
    }
    assert PackageManifest.model_validate(env).lock[0].name == "numpy"  # PEP 503
    hook = dict(env, files=[{"path": "site/evil.pth", "sha256": sha(b"x"), "size": 1}])
    with pytest.raises(ValidationError, match=r"\.pth"):
        PackageManifest.model_validate(hook)
    with pytest.raises(ValidationError, match="lock"):
        PackageManifest.model_validate(dict(env, lock=[]))
    dataset = {"schema_version": 1, "kind": "dataset", "name": "d", "version": "1", "files": []}
    with pytest.raises(ValidationError, match="no entry"):
        PackageManifest.model_validate(dict(dataset, entry={"script": "x.py"}))


def test_policy_limits_are_configurable_not_hardcoded():
    manifest = PackageManifest.model_validate(
        _manifest(
            files=[{"path": "main.py", "sha256": sha(b"x"), "size": 10_000}],
            config={"k": "v" * 500},
            limits={"max_runtime_seconds": 7200},
        )
    )
    assert policy_problems(manifest, PackagePolicy()) == []
    strict = PackagePolicy(max_file_bytes=1000, max_config_bytes=100, max_runtime_seconds=60)
    problems = " | ".join(policy_problems(manifest, strict))
    assert "file over 1000" in problems and "config too large" in problems
    assert "runtime limit above policy" in problems


def test_digest_is_canonical():
    a = PackageManifest.model_validate(_manifest(config={"b": 1, "a": 2}))
    b = PackageManifest.model_validate(json.loads(json.dumps(_manifest(config={"a": 2, "b": 1}))))
    assert a.digest() == b.digest()
    assert a.digest() != PackageManifest.model_validate(_manifest(version="1.1")).digest()


# -- transfer ---------------------------------------------------------------------------------


def _put(
    client, headers, upload_id, offset, data, *, chunk_sha=None, encoding="identity", body=None
):
    return client.put(
        f"{API}/blobs/uploads/{upload_id}",
        params={"offset": offset},
        content=data if body is None else body,
        headers={
            **headers,
            CHUNK_SHA256_HEADER: chunk_sha or sha(data),
            CHUNK_ENCODING_HEADER: encoding,
            CHUNK_RAW_SIZE_HEADER: str(len(data)),
        },
    )


def _start(client, headers, data):
    response = client.post(
        f"{API}/blobs/uploads", headers=headers, json={"sha256": sha(data), "size": len(data)}
    )
    assert response.status_code == 200, response.text
    return response.json()


def _upload(client, headers, data):
    start = _start(client, headers, data)
    if start["upload_id"] is None:
        return
    if data:  # an empty file has no chunks, as in ChunkedUploader
        assert _put(client, headers, start["upload_id"], 0, data).status_code == 200
    done = client.post(f"{API}/blobs/uploads/{start['upload_id']}/complete", headers=headers)
    assert done.status_code == 200, done.text


def test_upload_resume_retry_and_dedup(client, student_headers):
    data = b"A" * 1000 + b"B" * 1000
    uid = _start(client, student_headers, data)["upload_id"]
    assert _put(client, student_headers, uid, 0, data[:1000]).json()["received"] == 1000
    # The client crashed; it starts again and resumes where the server says it is.
    again = _start(client, student_headers, data)
    assert again["upload_id"] == uid and again["received"] == 1000
    # A retried chunk (lost response) at the same offset is harmless.
    assert _put(client, student_headers, uid, 0, data[:1000]).json()["received"] == 1000
    assert _put(client, student_headers, uid, 1000, data[1000:]).json()["received"] == 2000
    done = client.post(f"{API}/blobs/uploads/{uid}/complete", headers=student_headers)
    assert done.json()["sha256"] == sha(data)
    # Owned now: the next upload of the same content moves no bytes.
    assert _start(client, student_headers, data)["upload_id"] is None
    assert client.get(f"{API}/blobs/{sha(data)}", headers=student_headers).content == data
    ranged = client.get(
        f"{API}/blobs/{sha(data)}", headers={**student_headers, "Range": "bytes=1500-"}
    )
    assert ranged.status_code == 206 and ranged.content == data[1500:]


def test_chunk_writes_run_off_the_event_loop(client, student_headers, app, monkeypatch):
    """Hashing and fsync on the loop would stall every node's heartbeat."""
    store = app.state.blob_store
    real_write = store.write_at
    on_loop = []

    def spy(*args):
        try:
            asyncio.get_running_loop()
            on_loop.append(True)
        except RuntimeError:
            on_loop.append(False)
        real_write(*args)

    monkeypatch.setattr(store, "write_at", spy)
    data = b"x" * 100
    uid = _start(client, student_headers, data)["upload_id"]
    assert _put(client, student_headers, uid, 0, data).status_code == 200
    assert on_loop == [False]


def test_chunks_for_one_upload_are_written_one_at_a_time(client, student_headers, app, monkeypatch):
    """A retry racing its original must not have two writers in the same partial file."""
    store = app.state.blob_store
    real_write = store.write_at
    guard = threading.Lock()
    active = peak = 0

    def slow_write(*args):
        nonlocal active, peak
        with guard:
            active += 1
            peak = max(peak, active)
        time.sleep(0.2)
        real_write(*args)
        with guard:
            active -= 1

    monkeypatch.setattr(store, "write_at", slow_write)
    data = b"y" * 100
    uid = _start(client, student_headers, data)["upload_id"]
    with ThreadPoolExecutor(2) as pool:
        codes = list(
            pool.map(lambda _: _put(client, student_headers, uid, 0, data).status_code, range(2))
        )
    assert codes == [200, 200]
    assert peak == 1


def test_corrupted_gapped_and_mismatched_uploads_are_rejected(client, student_headers, app):
    data = b"payload" * 100
    uid = _start(client, student_headers, data)["upload_id"]
    assert _put(client, student_headers, uid, 0, data, chunk_sha="0" * 64).status_code == 422
    assert _put(client, student_headers, uid, 5, data[5:]).status_code == 409  # gap
    status = client.get(f"{API}/blobs/uploads/{uid}", headers=student_headers).json()
    assert status["received"] == 0
    # Every chunk is valid, but the whole is not the declared blob.
    other = b"z" * len(data)
    lying = client.post(
        f"{API}/blobs/uploads",
        headers=student_headers,
        json={"sha256": sha(b"declared-but-not-sent" * 34)[:64], "size": len(other)},
    ).json()["upload_id"]
    assert _put(client, student_headers, lying, 0, other).status_code == 200
    final = client.post(f"{API}/blobs/uploads/{lying}/complete", headers=student_headers)
    assert final.status_code == 422
    assert not any(app.state.blob_store.root.glob(f"*/{sha(other)}"))
    assert not list((app.state.blob_store.root / "uploads").glob("*.part"))


def test_decompression_bombs_and_oversize_are_rejected(client, student_headers, app):
    app.state.settings = app.state.settings.model_copy(
        update={"package_policy_json": json.dumps({"max_file_bytes": 8192, "chunk_bytes": 65536})}
    )
    too_big = client.post(
        f"{API}/blobs/uploads", headers=student_headers, json={"sha256": sha(b"x"), "size": 10**9}
    )
    assert too_big.status_code == 413
    data = b"\0" * 4000
    uid = _start(client, student_headers, data)["upload_id"]
    # Declares 4000 raw bytes but inflates to 2 MB: decoding stops after 4001 bytes.
    bomb = zlib.compress(b"\0" * 2_000_000)
    assert (
        _put(client, student_headers, uid, 0, data, encoding="zlib", body=bomb).status_code == 413
    )
    # A ~20-byte body claiming 4000 bytes exceeds the 100x ratio policy: refused undecoded.
    tiny = zlib.compress(data)
    assert len(data) > len(tiny) * PackagePolicy().max_compression_ratio
    assert (
        _put(client, student_headers, uid, 0, data, encoding="zlib", body=tiny).status_code == 413
    )
    garbage = _put(client, student_headers, uid, 0, data, encoding="zlib", body=b"not zlib" * 10)
    assert garbage.status_code == 422
    status = client.get(f"{API}/blobs/uploads/{uid}", headers=student_headers).json()
    assert status["received"] == 0  # nothing was written by any rejected chunk


def test_no_cross_user_existence_oracle(client, make_user, login, student_headers):
    data = b"secret dataset bytes"
    _upload(client, student_headers, data)
    make_user("mallory")
    mallory = login("mallory")
    # Mallory knows the hash, but she is still asked to upload (no "already exists" answer),
    # and she cannot download it.
    assert _start(client, mallory, data)["upload_id"] is not None
    assert client.get(f"{API}/blobs/{sha(data)}", headers=mallory).status_code == 404
    # A package naming a blob she does not possess is refused.
    manifest = _manifest(files=[{"path": "main.py", "sha256": sha(data), "size": len(data)}])
    refused = client.post(f"{API}/packages", headers=mallory, json=manifest)
    assert refused.status_code == 422 and "not uploaded by you" in refused.text


# -- concurrent requests on one upload --------------------------------------------------------


@pytest.fixture(params=["user", "node"])
def filled_upload(request, client, student_headers):
    """An upload that holds all its bytes and is ready to complete: (url, headers, data),
    once for each of the two sets of routes."""
    data = b"the bytes the name promises" * 100
    body = {"sha256": sha(data), "size": len(data)}
    if request.param == "user":
        base, headers = f"{API}/blobs/uploads", student_headers
    else:
        digest, _ = request.getfixturevalue("uploaded_package")
        app, enroll, inventory = map(
            request.getfixturevalue, ("app", "enroll", "inventory_factory")
        )
        job, headers, attempt = _assigned(
            app, client, student_headers, enroll, inventory, digest, "race-node"
        )
        base = f"{API}/agent/blobs/uploads"
        body |= {"job_id": job["id"], "attempt": attempt}
    url = f"{base}/{client.post(base, headers=headers, json=body).json()['upload_id']}"
    assert _rewrite(client, url, headers, data).status_code == 200
    return url, headers, data


def _rewrite(client, url, headers, data):
    return client.put(
        url,
        params={"offset": 0},
        content=data,
        headers={**headers, CHUNK_SHA256_HEADER: sha(data)},
    )


@pytest.fixture
def before_rename(monkeypatch):
    """Send a request after `finalize` has hashed the partial file and before it names it.
    The rename goes ahead once that request has answered or `held_up()` says it is waiting,
    so a slow machine cannot make a missing lock look present."""
    real_replace = os.replace
    futures = []
    with ThreadPoolExecutor(max_workers=1) as pool:

        def arm(send, held_up):
            def replace(src, dst):
                if str(src).endswith(".part") and not futures:
                    futures.append(pool.submit(send))
                    deadline = time.monotonic() + 30
                    while not (futures[0].done() or held_up()):
                        assert time.monotonic() < deadline, "neither answered nor waiting"
                        time.sleep(0.01)
                real_replace(src, dst)

            monkeypatch.setattr(os, "replace", replace)
            return futures

        yield arm


@pytest.fixture
def lock_contended(monkeypatch):
    """Watch the upload lock: the returned function says whether a request had to wait."""
    lock, contended = threading.Lock(), threading.Event()

    class Watched:
        def __enter__(self):
            if not lock.acquire(blocking=False):
                contended.set()
                lock.acquire()

        def __exit__(self, *exc):
            lock.release()

    monkeypatch.setattr(packages_service, "UPLOAD_LOCKS", (Watched(),))
    return contended.is_set


def _assert_late_chunk_is_refused(app, client, filled_upload, before_rename, held_up):
    url, headers, data = filled_upload
    late = before_rename(lambda: _rewrite(client, url, headers, bytes(len(data))), held_up)
    done = client.post(f"{url}/complete", headers=headers)
    assert done.status_code == 200, done.text
    assert sha(app.state.blob_store.path(sha(data)).read_bytes()) == sha(data)
    assert late[0].result(timeout=30).status_code == 409


def test_a_chunk_cannot_change_a_file_between_its_hash_and_its_name(
    app, client, filled_upload, before_rename, lock_contended
):
    _assert_late_chunk_is_refused(app, client, filled_upload, before_rename, lock_contended)


def test_the_row_lock_covers_a_second_worker_process(
    app, client, filled_upload, before_rename, monkeypatch
):
    """Workers share no thread lock, so only the database can make one wait for another."""
    if app.state.engine.dialect.name != "postgresql":
        pytest.skip("SQLite has no row locks")
    monkeypatch.setattr(packages_service, "UPLOAD_LOCKS", (nullcontext(),))
    waiting = text(
        "SELECT count(*) FROM pg_stat_activity "
        "WHERE datname = current_database() AND wait_event_type = 'Lock'"
    )

    def held_up():
        with app.state.engine.connect() as connection:
            return connection.scalar(waiting) > 0

    _assert_late_chunk_is_refused(app, client, filled_upload, before_rename, held_up)


def test_a_second_complete_waits_and_sees_the_first(
    client, filled_upload, before_rename, lock_contended
):
    url, headers, _ = filled_upload
    late = before_rename(lambda: client.post(f"{url}/complete", headers=headers), lock_contended)
    done = client.post(f"{url}/complete", headers=headers)
    assert done.status_code == 200, done.text
    assert late[0].result(timeout=30).status_code == 409


def test_waiting_for_an_upload_holds_no_database_connection(
    app, client, filled_upload, monkeypatch
):
    """Otherwise requests queued behind a long hash could empty the pool, and the one
    holding the lock could not get a connection to finish."""
    held = []

    class Spy:
        def __enter__(self):
            held.append(app.state.engine.pool.checkedout())

        def __exit__(self, *exc):
            pass

    monkeypatch.setattr(packages_service, "UPLOAD_LOCKS", (Spy(),))
    url, headers, data = filled_upload
    assert _rewrite(client, url, headers, data).status_code == 200
    assert client.post(f"{url}/complete", headers=headers).status_code == 200
    assert held[-2:] == [0, 0]


# -- two uploads of the same bytes, and the sweep ---------------------------------------------


def _upload_row(app, url):
    with app.state.sessionmaker() as db:
        return db.get(BlobUpload, uuid.UUID(url.rsplit("/", 1)[1]))


def test_a_retry_after_the_data_is_gone_says_so_and_can_start_again(app, client, filled_upload):
    """The bytes are moved into the store before the commit. If the commit fails, the
    session is still open but has no data: hashing an empty file instead would tell the
    client its content was wrong."""
    url, headers, data = filled_upload
    failed = []

    def fail_once(connection, cursor, statement, *args):
        if statement.startswith("INSERT INTO blobs ") and not failed:
            failed.append(True)
            raise RuntimeError("the database went away")

    event.listen(app.state.engine, "before_cursor_execute", fail_once)
    with pytest.raises(RuntimeError):
        client.post(f"{url}/complete", headers=headers)
    assert _upload_row(app, url).state == "open"

    retry = client.post(f"{url}/complete", headers=headers)
    assert retry.status_code == 409 and "start the upload again" in retry.json()["detail"]
    assert _upload_row(app, url).state == "failed"  # or the client would resume it forever

    again = url.rsplit("/", 1)[0]
    row = _upload_row(app, url)
    body = {"sha256": row.sha256, "size": row.size}
    if row.job_id is not None:
        body |= {"job_id": str(row.job_id), "attempt": row.attempt}
    fresh = client.post(again, headers=headers, json=body).json()
    assert fresh["upload_id"] != str(row.id) and fresh["received"] == 0
    assert _rewrite(client, f"{again}/{fresh['upload_id']}", headers, data).status_code == 200
    done = client.post(f"{again}/{fresh['upload_id']}/complete", headers=headers)
    assert done.status_code == 200, done.text


class _NoLock:
    """In place of the upload lock, as between two worker processes, which share none."""

    def acquire(self, blocking=True):
        return True

    def release(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass


def _waiting_on_a_row_lock(app):
    if app.state.engine.dialect.name != "postgresql":
        return False
    with app.state.engine.connect() as connection:
        return (
            connection.scalar(
                text(
                    "SELECT count(*) FROM pg_stat_activity "
                    "WHERE datname = current_database() AND wait_event_type = 'Lock'"
                )
            )
            > 0
        )


@pytest.fixture
def meet_before_insert(app, monkeypatch):
    """Hold two requests just before they insert into `table`, so that both have already
    decided what to do while neither has committed."""
    if app.state.engine.dialect.name != "postgresql":
        pytest.skip("SQLite lets one writer in at a time, so the two inserts cannot cross")
    monkeypatch.setattr(packages_service, "UPLOAD_LOCKS", (_NoLock(),))

    def arm(table):
        barrier = threading.Barrier(2, timeout=20)

        def meet(connection, cursor, statement, *args):
            if statement.startswith(f"INSERT INTO {table} "):
                barrier.wait()

        event.listen(app.state.engine, "before_cursor_execute", meet)

    return arm


def _filled(client, headers, data):
    url = f"{API}/blobs/uploads/{_start(client, headers, data)['upload_id']}"
    assert _rewrite(client, url, headers, data).status_code == 200
    return url


def _complete_both_at_once(client, both):
    with ThreadPoolExecutor(max_workers=2) as pool:
        done = [pool.submit(client.post, f"{url}/complete", headers=h) for h, url in both]
        assert [f.result(timeout=60).status_code for f in done] == [200, 200]


def test_two_users_completing_the_same_bytes_at_once_both_succeed(
    client, student_headers, make_user, login, meet_before_insert
):
    make_user("second")
    data = b"a dataset two students upload at the same moment"
    everyone = (student_headers, login("second"))
    both = [(headers, _filled(client, headers, data)) for headers in everyone]
    meet_before_insert("blobs")
    _complete_both_at_once(client, both)
    for headers in everyone:
        assert client.get(f"{API}/blobs/{sha(data)}", headers=headers).content == data


def test_one_user_completing_the_same_bytes_twice_at_once_succeeds(
    app, client, student_headers, make_user, login, meet_before_insert
):
    """The blob is already stored, so only the ownership row is new."""
    make_user("first")
    data = b"stored by someone else, then uploaded twice by one student"
    _upload(client, login("first"), data)
    url = _filled(client, student_headers, data)
    # Two starts at once each open a session; one after another, the second would resume.
    with app.state.sessionmaker() as db:
        original = db.get(BlobUpload, uuid.UUID(url.rsplit("/", 1)[1]))
        columns = BlobUpload.__table__.columns.keys()
        twin = BlobUpload(**{c: getattr(original, c) for c in columns if c != "id"})
        db.add(twin)
        db.commit()
    store = app.state.blob_store
    shutil.copyfile(store.partial(original.id), store.partial(twin.id))
    meet_before_insert("blob_owners")
    second = f"{API}/blobs/uploads/{twin.id}"
    _complete_both_at_once(client, [(student_headers, url), (student_headers, second)])


def test_outputs_and_an_upload_of_the_same_bytes_at_once_both_succeed(
    app,
    client,
    student_headers,
    enroll,
    inventory_factory,
    uploaded_package,
    meet_before_insert,
):
    """Both make the job owner an owner of the blob."""
    digest, _ = uploaded_package
    job, node, attempt = _assigned(
        app, client, student_headers, enroll, inventory_factory, digest, "owner-node"
    )
    result = b"a result its owner also uploads by hand"
    assert _node_put_blob(client, node, job["id"], attempt, result).status_code == 200
    url = _filled(client, student_headers, result)
    outputs = {
        "attempt": attempt,
        "files": [{"path": "r.txt", "sha256": sha(result), "size": len(result)}],
    }
    meet_before_insert("blob_owners")
    with ThreadPoolExecutor(max_workers=2) as pool:
        reported = pool.submit(
            client.put, f"{API}/agent/jobs/{job['id']}/outputs", headers=node, json=outputs
        )
        done = pool.submit(client.post, f"{url}/complete", headers=student_headers)
        assert reported.result(timeout=60).status_code == 204
        assert done.result(timeout=60).status_code == 200


def test_losing_the_rename_to_an_identical_upload_succeeds(app, client, filled_upload, monkeypatch):
    """Two uploads of the same bytes can both find no file and both rename onto it.
    Windows refuses one of the renames."""
    url, headers, data = filled_upload
    real_replace = os.replace

    def lose(src, dst):
        if not str(src).endswith(".part"):
            return real_replace(src, dst)
        shutil.copyfile(src, dst)  # the other upload got there first
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(os, "replace", lose)
    done = client.post(f"{url}/complete", headers=headers)
    assert done.status_code == 200, done.text
    assert app.state.blob_store.path(sha(data)).read_bytes() == data
    assert not list((app.state.blob_store.root / "uploads").glob("*.part"))


def test_a_rename_refused_for_another_reason_is_not_hidden(client, filled_upload, monkeypatch):
    url, headers, _ = filled_upload

    def refuse(src, dst):
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(os, "replace", refuse)
    with pytest.raises(PermissionError):
        client.post(f"{url}/complete", headers=headers)


def _expire_in_a_minute(app, clock, url):
    with app.state.sessionmaker() as db:
        row = db.get(BlobUpload, uuid.UUID(url.rsplit("/", 1)[1]))
        row.expires_at = clock.now + timedelta(minutes=1)
        db.commit()


@pytest.fixture
def during_complete(monkeypatch):
    """Run `action` once, inside a completion: while the partial file is open for hashing
    (Windows refuses to delete it then), or between the hash and the rename."""

    def arm(moment, action):
        fired = []

        def fire():
            if not fired:
                fired.append(True)
                action()

        if moment == "hashing":

            class Digest:
                def __init__(self):
                    self._digest = hashlib.sha256()

                def update(self, block):
                    fire()
                    self._digest.update(block)

                def hexdigest(self):
                    return self._digest.hexdigest()

            monkeypatch.setattr(packages_service, "hashlib", SimpleNamespace(sha256=Digest))
        else:
            real_replace = os.replace

            def replace(src, dst):
                if str(src).endswith(".part"):
                    fire()
                real_replace(src, dst)

            monkeypatch.setattr(os, "replace", replace)
        return fired

    return arm


def _complete_while_sweeping(app, client, filled_upload, during_complete, moment, sweeper, die):
    url, headers, data = filled_upload
    swept = []
    with ThreadPoolExecutor(max_workers=1) as pool:

        def sweep():
            die()
            # Every upload start sweeps. It must answer while the completion is still busy.
            future = pool.submit(_start, client, sweeper, b"someone else's file")
            swept.append(future.result(timeout=10))

        fired = during_complete(moment, sweep)
        done = client.post(f"{url}/complete", headers=headers)
    assert fired and swept
    assert done.status_code == 200, done.text
    assert _upload_row(app, url).state == "complete"
    assert app.state.blob_store.path(sha(data)).read_bytes() == data


@pytest.mark.parametrize("workers", ["one", "two"])
@pytest.mark.parametrize("moment", ["hashing", "renaming"])
def test_a_sweep_leaves_an_upload_that_is_being_completed(
    app,
    client,
    clock,
    make_user,
    login,
    filled_upload,
    during_complete,
    monkeypatch,
    moment,
    workers,
):
    if workers == "two":
        if app.state.engine.dialect.name != "postgresql":
            pytest.skip("SQLite has no row locks")
        monkeypatch.setattr(packages_service, "UPLOAD_LOCKS", (_NoLock(),))
    make_user("sweeper")
    sweeper = login("sweeper")
    _expire_in_a_minute(app, clock, filled_upload[0])
    _complete_while_sweeping(
        app,
        client,
        filled_upload,
        during_complete,
        moment,
        sweeper,
        lambda: clock.advance(minutes=2),
    )


@pytest.mark.parametrize("filled_upload", ["node"], indirect=True)
def test_a_sweep_leaves_a_stale_attempts_upload_that_is_being_completed(
    app, client, make_user, login, filled_upload, during_complete
):
    make_user("sweeper")
    sweeper = login("sweeper")

    def cancel_the_job():
        with app.state.sessionmaker() as db:
            db.get(Job, _upload_row(app, filled_upload[0]).job_id).state = JobState.CANCELLED
            db.commit()

    _complete_while_sweeping(
        app, client, filled_upload, during_complete, "renaming", sweeper, cancel_the_job
    )


def test_a_sweep_does_not_overwrite_a_completion_it_raced(app, client, clock, filled_upload):
    """The upload completes after the sweep has selected it and before the sweep acts. The
    sweep here runs for the uploader, starting the same bytes again."""
    url, headers, data = filled_upload
    row = _upload_row(app, url)
    body = {"sha256": row.sha256, "size": row.size}
    if row.job_id is not None:
        body |= {"job_id": str(row.job_id), "attempt": row.attempt}
    _expire_in_a_minute(app, clock, url)
    started_in_time = clock.now
    clock.advance(minutes=2)
    expired_by = clock.now
    finishing = []
    with ThreadPoolExecutor(max_workers=1) as pool:

        def complete_after_the_select(state):
            if finishing or not state.is_select:
                return None
            if "blob_uploads.expires_at <=" not in str(state.statement):
                return None
            selected = state.invoke_statement().freeze()
            clock.now = started_in_time
            finishing.append(pool.submit(client.post, f"{url}/complete", headers=headers))
            deadline = time.monotonic() + 30
            while not (finishing[0].done() or _waiting_on_a_row_lock(app)):
                assert time.monotonic() < deadline, "neither answered nor waiting"
                time.sleep(0.01)
            clock.now = expired_by
            return selected()

        event.listen(app.state.sessionmaker, "do_orm_execute", complete_after_the_select)
        again = client.post(url.rsplit("/", 1)[0], headers=headers, json=body)
        done = finishing[0].result(timeout=30)
    assert done.status_code == 200, done.text
    assert _upload_row(app, url).state == "complete"
    assert again.status_code == 200, again.text
    if app.state.engine.dialect.name == "sqlite":
        # The completion has finished, so the uploader is seen to hold the blob. On
        # PostgreSQL the sweep's row lock holds it back and the restart is answered first.
        assert again.json()["upload_id"] is None, again.text
    assert app.state.blob_store.path(sha(data)).read_bytes() == data


def test_one_sweep_closes_every_dead_upload_on_one_lock(
    app, client, clock, student_headers, monkeypatch
):
    """Uploads share lock stripes, so a sweep meets a lock it already holds."""
    lock = threading.Lock()
    monkeypatch.setattr(packages_service, "UPLOAD_LOCKS", (lock,))
    urls = [_filled(client, student_headers, bytes([n]) * 10) for n in range(3)]
    for url in urls:
        _expire_in_a_minute(app, clock, url)
    clock.advance(minutes=2)
    _start(client, student_headers, b"runs the sweep")
    assert [_upload_row(app, url).state for url in urls] == ["expired"] * 3
    assert not list((app.state.blob_store.root / "uploads").glob("*.part"))
    assert not lock.locked()


# -- registration, approval, pipeline -----------------------------------------------------------


@pytest.fixture
def uploaded_package(client, student_headers):
    main = b"print('hello from a package')\n"
    _upload(client, student_headers, main)
    body = _manifest(files=[{"path": "main.py", "sha256": sha(main), "size": len(main)}])
    response = client.post(f"{API}/packages", headers=student_headers, json=body)
    assert response.status_code == 201, response.text
    return response.json()["digest"], main


def test_registration_checks_sizes_and_approvals(client, student_headers, admin_headers):
    main = b"x = 1\n"
    _upload(client, student_headers, main)
    wrong = _manifest(files=[{"path": "main.py", "sha256": sha(main), "size": 999}])
    assert client.post(f"{API}/packages", headers=student_headers, json=wrong).status_code == 422
    site = b"# numpy stand-in\n"
    _upload(client, student_headers, site)
    env = {
        "schema_version": 1,
        "kind": "environment",
        "name": "sci",
        "version": "1",
        "python": "3.12",
        "lock": [{"name": "numpy", "version": "1.26.4"}],
        "platform": "win_amd64",
        "files": [{"path": "site/numpy.py", "sha256": sha(site), "size": len(site)}],
    }
    env_digest = client.post(f"{API}/packages", headers=student_headers, json=env).json()["digest"]
    needs = _manifest(
        files=[{"path": "main.py", "sha256": sha(main), "size": len(main)}],
        environment=env_digest,
        requirements=[{"name": "numpy", "version": "1.26.4"}],
    )
    unapproved = client.post(f"{API}/packages", headers=student_headers, json=needs)
    assert unapproved.status_code == 422 and "approved environment" in unapproved.text
    approve = f"{API}/admin/packages/{env_digest}/approve"
    assert client.post(approve, headers=student_headers).status_code == 403
    assert client.post(approve, headers=admin_headers).status_code == 200
    assert client.post(f"{API}/packages", headers=student_headers, json=needs).status_code == 201
    mismatch = dict(needs, requirements=[{"name": "numpy", "version": "2.0.0"}])
    bad = client.post(f"{API}/packages", headers=student_headers, json=mismatch)
    assert bad.status_code == 422 and "not in the approved environment" in bad.text
    bad = client.post(f"{API}/packages", headers=student_headers, json=dict(needs, python="3.11"))
    assert bad.status_code == 422 and "Python 3.11" in bad.text


def test_package_jobs_are_refused_while_user_code_is_disabled(
    client, student_headers, uploaded_package
):
    digest, _ = uploaded_package
    response = client.post(
        f"{API}/jobs",
        headers=student_headers,
        json={"kind": "cpu", "total_units": 1, "package": digest},
    )
    assert response.status_code == 403 and "disabled" in response.text


def _sync(client, headers, *, user_code=False):
    return client.post(
        f"{API}/agent/jobs/sync",
        headers=headers,
        json={
            "protocol_version": PROTOCOL_VERSION,
            "reports": [],
            "capacity": {
                "accept": True,
                "slots": 2,
                "kinds": ["cpu"],
                "memory_available_mb": 4096,
                "user_code": user_code,
                "python": "3.12" if user_code else None,
                "platform": "win_amd64" if user_code else None,
            },
        },
    ).json()


def _eligible(app, enroll, inventory_factory, hostname, *, allowed=True, appcontainer=True):
    """Enroll a node that may receive package jobs: verified AppContainer reported in its
    inventory, and the administrator's per-node flag set (ADR 0003)."""
    from udcs_controller.nodes.models import Node
    from udcs_controller.nodes.service import node_image

    body, headers, _ = enroll(inventory_factory(hostname=hostname, appcontainer=appcontainer))
    with app.state.sessionmaker() as db:
        node = db.get(Node, uuid.UUID(body["node_id"]))
        node.user_code_allowed = allowed
        node.user_code_image = node_image(node)  # as a grant after a passing audit would
        db.commit()
    return body, headers, None


def _package_job(app, client, headers, digest):
    app.state.settings = app.state.settings.model_copy(update={"user_code_enabled": True})
    response = client.post(
        f"{API}/jobs", headers=headers, json={"kind": "cpu", "total_units": 1, "package": digest}
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_end_to_end_package_pipeline_without_execution(
    app, client, student_headers, enroll, inventory_factory, uploaded_package, tmp_path
):
    """User upload -> registration -> scheduling -> node fetch, verify and stage -> outputs
    -> user download. The package never executes: here a test node offers user code only
    to drive the pipeline."""
    digest, main = uploaded_package
    job = _package_job(app, client, student_headers, digest)
    _, node, _ = _eligible(app, enroll, inventory_factory, "pkg-node")
    _, other, _ = _eligible(app, enroll, inventory_factory, "other-node")
    assert _sync(client, node, user_code=False)["assignments"] == []  # only to offering nodes
    [assignment] = _sync(client, node, user_code=True)["assignments"]
    assert assignment["spec"]["package"] == digest
    attempt = assignment["attempt"]

    closure = client.get(
        f"{API}/agent/jobs/{job['id']}/package", headers=node, params={"attempt": attempt}
    ).json()
    manifests = {d: PackageManifest.model_validate(m) for d, m in closure["manifests"].items()}
    package = manifests[digest]
    blob_url = f"{API}/agent/blobs/{sha(main)}"
    # Fencing: another node, or a stale attempt, cannot read the package.
    params = {"job": job["id"], "attempt": attempt}
    assert client.get(blob_url, headers=other, params=params).status_code == 404
    stale = {"job": job["id"], "attempt": attempt + 1}
    assert client.get(blob_url, headers=node, params=stale).status_code == 404

    node_http = TestClient(app, headers=node)
    data_dir = tmp_path / "node"
    cache = NodeCache(data_dir)
    for item in package.files:
        _, moved = fetch_blob(
            node_http,
            f"{API}/agent/blobs/{item.sha256}",
            item.sha256,
            item.size,
            cache,
            params=params,
        )
        assert moved == item.size
    _, moved = fetch_blob(node_http, "unused", sha(main), len(main), cache)
    assert moved == 0  # node-local deduplication

    staged = stage_package(data_dir, job["id"], attempt, package, manifests, cache)
    assert staged.entry.read_bytes() == main
    assert staged.output.is_dir() and staged.config.read_bytes() == b"{}"
    assert staged.root.name.endswith(f"-{attempt}")  # unique per job and attempt

    # Pretend the (disabled) execution produced outputs; collect and return them.
    (staged.output / "result.csv").write_bytes(b"a,b\n1,2\n")
    (staged.output / "plots").mkdir()
    (staged.output / "plots" / "p.svg").write_bytes(b"<svg/>")
    outputs, paths = collect_outputs(
        staged.output,
        attempt=attempt,
        snapshot_dir=staged.collected,
        max_files=10,
        max_bytes=10_000,
    )
    assert all(p.is_relative_to(staged.collected) for p in paths.values())  # private copy
    uploader = ChunkedUploader(
        node_http, prefix=f"{API}/agent/blobs", extra={"job_id": job["id"], "attempt": attempt}
    )
    for item in outputs.files:
        uploader.upload(paths[item.path], sha256=item.sha256)
    url = f"{API}/agent/jobs/{job['id']}/outputs"
    assert node_http.put(url, json=outputs.model_dump(mode="json")).status_code == 204
    stale_outputs = dict(outputs.model_dump(mode="json"), attempt=attempt + 1)
    assert node_http.put(url, json=stale_outputs).status_code == 409

    listed = client.get(f"{API}/jobs/{job['id']}/outputs", headers=student_headers).json()
    assert [f["path"] for f in listed["outputs"]["files"]] == ["plots/p.svg", "result.csv"]
    csv = next(f for f in listed["outputs"]["files"] if f["path"] == "result.csv")
    assert (
        client.get(f"{API}/blobs/{csv['sha256']}", headers=student_headers).content == b"a,b\n1,2\n"
    )


def test_output_limits_and_missing_blobs_are_enforced(
    app, client, student_headers, enroll, inventory_factory, uploaded_package
):
    digest, _ = uploaded_package
    job = _package_job(app, client, student_headers, digest)
    _, node, _ = _eligible(app, enroll, inventory_factory, "lim-node")
    [assignment] = _sync(client, node, user_code=True)["assignments"]
    url = f"{API}/agent/jobs/{job['id']}/outputs"
    never = {
        "attempt": assignment["attempt"],
        "files": [{"path": "out.bin", "sha256": sha(b"never"), "size": 5}],
    }
    assert client.put(url, headers=node, json=never).status_code == 422
    too_big = {
        "attempt": assignment["attempt"],
        "files": [{"path": "big.bin", "sha256": sha(b"x"), "size": 10**12}],
    }
    assert client.put(url, headers=node, json=too_big).status_code == 413


def test_tampered_node_cache_is_caught_at_staging(
    tmp_path, client, student_headers, uploaded_package
):
    digest, main = uploaded_package
    package = PackageManifest.model_validate(
        client.get(f"{API}/packages/{digest}", headers=student_headers).json()["manifest"]
    )
    cache = NodeCache(tmp_path)
    blob = cache.path(sha(main))
    blob.parent.mkdir(parents=True)
    evil = b"x" * len(main)  # same length: only the hash can catch it
    assert evil != main
    blob.write_bytes(evil)  # replaced after download
    with pytest.raises(VerificationError):
        stage_package(tmp_path, str(uuid.uuid4()), 1, package, {digest: package}, cache)
    assert not any((tmp_path / "staging").iterdir())  # nothing left behind


def test_chunked_uploader_resumes_after_a_dropped_connection(client, student_headers, app):
    data = bytes(range(256)) * 600  # 153600 bytes: three 64 KiB chunks
    app.state.settings = app.state.settings.model_copy(
        update={"package_policy_json": json.dumps({"chunk_bytes": 65536})}
    )
    real = TestClient(app, headers=student_headers)
    dropped = {"count": 0}

    class Flaky(httpx.BaseTransport):
        def handle_request(self, request):
            query = request.url.query.decode() if isinstance(request.url.query, bytes) else ""
            if request.method == "PUT" and dropped["count"] == 0 and "offset=65536" in query:
                dropped["count"] += 1
                raise httpx.ReadError("connection dropped")
            return real._transport.handle_request(request)

    flaky = httpx.Client(transport=Flaky(), base_url=str(real.base_url), headers=dict(real.headers))
    path = app.state.blob_store.root.parent / "big.bin"
    path.write_bytes(data)
    stats = ChunkedUploader(flaky, prefix=f"{API}/blobs", compress=False).upload(path)
    assert dropped["count"] == 1 and stats.size == len(data)
    assert client.get(f"{API}/blobs/{sha(data)}", headers=student_headers).content == data


def test_decompression_is_always_bounded(client, student_headers, monkeypatch):
    """A bomb must be stopped *while* decoding, not after inflating it fully."""
    import udcs_controller.packages.service as service

    calls = []
    real = zlib.decompressobj

    class Spy:
        def __init__(self):
            self._inner = real()

        def decompress(self, data, max_length=0):
            calls.append(max_length)
            return self._inner.decompress(data, max_length)

        def __getattr__(self, name):
            return getattr(self._inner, name)

    monkeypatch.setattr(service.zlib, "decompressobj", Spy)
    data = b"\0" * 4000
    uid = _start(client, student_headers, data)["upload_id"]
    bomb = zlib.compress(b"\0" * 100_000)
    _put(client, student_headers, uid, 0, data, encoding="zlib", body=bomb)
    assert calls and all(0 < bound <= len(data) + 1 for bound in calls)


# -- security review regressions (ADR 0002, "Review findings") ---------------------------------


def _node_put_blob(client, node, job_id, attempt, data):
    start = client.post(
        f"{API}/agent/blobs/uploads",
        headers=node,
        json={"sha256": sha(data), "size": len(data), "job_id": job_id, "attempt": attempt},
    )
    if start.status_code != 200 or start.json()["upload_id"] is None:
        return start
    uid = start.json()["upload_id"]
    if data:
        put = client.put(
            f"{API}/agent/blobs/uploads/{uid}",
            params={"offset": 0},
            content=data,
            headers={**node, CHUNK_SHA256_HEADER: sha(data), CHUNK_RAW_SIZE_HEADER: str(len(data))},
        )
        assert put.status_code == 200, put.text
    return client.post(f"{API}/agent/blobs/uploads/{uid}/complete", headers=node)


def _assigned(app, client, student_headers, enroll, inventory_factory, digest, host):
    job = _package_job(app, client, student_headers, digest)
    _, node, _ = _eligible(app, enroll, inventory_factory, host)
    [assignment] = _sync(client, node, user_code=True)["assignments"]
    return job, node, assignment["attempt"]


def test_outputs_cannot_claim_another_users_blob(
    app, client, student_headers, make_user, login, enroll, inventory_factory, uploaded_package
):
    """F1 (high): naming a hash in an output manifest must not grant the job owner a blob
    that exists in the store but was never uploaded by this attempt."""
    make_user("victim")
    victim = login("victim")
    secret = b"the victim's private thesis data"
    _upload(client, victim, secret)
    digest, _ = uploaded_package
    job, node, attempt = _assigned(
        app, client, student_headers, enroll, inventory_factory, digest, "f1-node"
    )
    url = f"{API}/agent/jobs/{job['id']}/outputs"
    claim = {"attempt": attempt, "files": [{"path": "x", "sha256": sha(secret), "size": 32}]}
    missing = {"attempt": attempt, "files": [{"path": "x", "sha256": sha(b"nope"), "size": 4}]}
    refused = client.put(url, headers=node, json=claim)
    absent = client.put(url, headers=node, json=missing)
    # The same answer for "exists but not uploaded here" and "does not exist": no oracle.
    assert refused.status_code == absent.status_code == 422
    assert refused.json()["detail"] == absent.json()["detail"]
    assert client.get(f"{API}/blobs/{sha(secret)}", headers=student_headers).status_code == 404

    # Uploaded by this attempt: accepted, and only once per attempt.
    result = b"a real output"
    assert _node_put_blob(client, node, job["id"], attempt, result).status_code == 200
    ok = {"attempt": attempt, "files": [{"path": "r.txt", "sha256": sha(result), "size": 13}]}
    assert client.put(url, headers=node, json=ok).status_code == 204
    assert client.put(url, headers=node, json=ok).status_code == 409


def test_node_uploads_are_bounded_per_attempt_and_fenced(
    app, client, student_headers, enroll, inventory_factory
):
    """A node cannot fill the store before it reports, nor upload after its attempt ends."""
    main = b"print(2)"
    _upload(client, student_headers, main)
    body = _manifest(
        files=[{"path": "main.py", "sha256": sha(main), "size": len(main)}],
        limits={"max_output_files": 2, "max_output_bytes": 100},
    )
    digest = client.post(f"{API}/packages", headers=student_headers, json=body).json()["digest"]
    job, node, attempt = _assigned(
        app, client, student_headers, enroll, inventory_factory, digest, "f2-node"
    )
    assert _node_put_blob(client, node, job["id"], attempt, b"one").status_code == 200
    again = _node_put_blob(client, node, job["id"], attempt, b"one")
    assert again.status_code == 200 and again.json()["upload_id"] is None  # already proven
    assert _node_put_blob(client, node, job["id"], attempt, b"x" * 101).status_code == 413
    assert _node_put_blob(client, node, job["id"], attempt, b"two").status_code == 200
    third = _node_put_blob(client, node, job["id"], attempt, b"three")
    assert third.status_code == 413 and "output files" in third.text

    with app.state.sessionmaker() as db:
        db.get(Job, uuid.UUID(job["id"])).state = JobState.CANCELLED
        db.commit()
    late = client.post(
        f"{API}/agent/blobs/uploads",
        headers=node,
        json={"sha256": sha(b"late"), "size": 4, "job_id": job["id"], "attempt": attempt},
    )
    assert late.status_code == 409


def test_abandoned_sessions_are_swept_and_reserve_quota(app, client, student_headers):
    """Expired partial files are deleted; open sessions count against the quota; the
    quota is re-checked at completion."""
    data = b"y" * 70_000
    uid = _start(client, student_headers, data)["upload_id"]
    assert _put(client, student_headers, uid, 0, data).status_code == 200
    partial = app.state.blob_store.partial(uuid.UUID(uid))
    assert partial.exists()
    with app.state.sessionmaker() as db:
        db.get(BlobUpload, uuid.UUID(uid)).expires_at -= timedelta(days=2)
        db.commit()
    _start(client, student_headers, b"any new upload runs the sweep")
    assert not partial.exists()
    done = client.post(f"{API}/blobs/uploads/{uid}/complete", headers=student_headers)
    assert done.status_code == 409

    app.state.settings = app.state.settings.model_copy(
        update={"package_policy_json": json.dumps({"user_storage_bytes": 200_000})}
    )
    first = client.post(
        f"{API}/blobs/uploads", headers=student_headers, json={"sha256": sha(b"a"), "size": 150_000}
    )
    assert first.status_code == 200
    second = client.post(
        f"{API}/blobs/uploads", headers=student_headers, json={"sha256": sha(b"b"), "size": 100_000}
    )
    assert second.status_code == 413


def test_oversized_request_bodies_are_refused_before_buffering(client, student_headers):
    """Chunk and JSON bodies are bounded by declared length and by bytes that arrive."""
    data = b"z" * 1000
    uid = _start(client, student_headers, data)["upload_id"]
    limit = PackagePolicy().chunk_bytes
    declared = client.put(
        f"{API}/blobs/uploads/{uid}",
        params={"offset": 0},
        content=b"\0" * (limit + 1),
        headers={**student_headers, CHUNK_SHA256_HEADER: sha(data)},
    )
    assert declared.status_code == 413

    def streamed():  # no Content-Length: chunked transfer encoding
        for _ in range(5):
            yield b"\0" * (2 * 2**20)

    counted = client.put(
        f"{API}/blobs/uploads/{uid}",
        params={"offset": 0},
        content=streamed(),
        headers={**student_headers, CHUNK_SHA256_HEADER: sha(data)},
    )
    assert counted.status_code == 413
    big_json = client.post(
        f"{API}/packages",
        headers={**student_headers, "content-type": "application/json"},
        content=b'{"x": "' + b"a" * (PackagePolicy().max_manifest_bytes + 2**20) + b'"}',
    )
    assert big_json.status_code == 413
    assert _put(client, student_headers, uid, 0, data).status_code == 200  # normal use works


def test_identical_content_registered_by_two_users_is_usable_by_both(
    app, client, student_headers, make_user, login, uploaded_package
):
    """Registering someone's content first must not lock them out."""
    digest, main = uploaded_package
    make_user("second")
    second = login("second")
    _upload(client, second, main)  # possession proven independently
    body = _manifest(files=[{"path": "main.py", "sha256": sha(main), "size": len(main)}])
    again = client.post(f"{API}/packages", headers=second, json=body)
    assert again.status_code == 201 and again.json()["digest"] == digest
    app.state.settings = app.state.settings.model_copy(update={"user_code_enabled": True})
    for headers in (student_headers, second):
        made = client.post(
            f"{API}/jobs",
            headers=headers,
            json={"kind": "cpu", "total_units": 1, "package": digest},
        )
        assert made.status_code == 201, made.text


def test_zero_byte_files_upload_and_register(client, student_headers):
    """An empty __init__.py is a normal package file."""
    _upload(client, student_headers, b"")
    main = b"import pkg\n"
    _upload(client, student_headers, main)
    body = _manifest(
        files=[
            {"path": "main.py", "sha256": sha(main), "size": len(main)},
            {"path": "pkg/__init__.py", "sha256": sha(b""), "size": 0},
        ]
    )
    assert client.post(f"{API}/packages", headers=student_headers, json=body).status_code == 201


def test_kill_switch_stops_dispatch_and_node_endpoints(
    app, client, student_headers, enroll, inventory_factory, uploaded_package
):
    """Turning user code off on the controller keeps package jobs from nodes, even ones
    that claim to offer user code, and closes the package endpoints."""
    digest, main = uploaded_package
    job = _package_job(app, client, student_headers, digest)  # submitted while on
    app.state.settings = app.state.settings.model_copy(update={"user_code_enabled": False})
    _, node, _ = _eligible(app, enroll, inventory_factory, "ks-node")
    assert _sync(client, node, user_code=True)["assignments"] == []
    closure = client.get(
        f"{API}/agent/jobs/{job['id']}/package", headers=node, params={"attempt": 1}
    )
    assert closure.status_code == 404
    blob = client.get(
        f"{API}/agent/blobs/{sha(main)}", headers=node, params={"job": job["id"], "attempt": 1}
    )
    assert blob.status_code == 404


# -- researcher-client support (listing, deployment, package on jobs, log cursor) -------------


def _approve_env(client, admin_headers, name, version):
    payload = f"{name}{version}".encode()
    _upload(client, admin_headers, payload)
    body = {
        "schema_version": 1,
        "kind": "environment",
        "name": name,
        "version": version,
        "python": "3.12",
        "platform": "win_amd64",
        "lock": [{"name": "numpy", "version": "2.1.3"}],
        "files": [{"path": "x.txt", "sha256": sha(payload), "size": len(payload)}],
    }
    digest = client.post(f"{API}/packages", headers=admin_headers, json=body).json()["digest"]
    return digest


def test_listing_shows_only_approved_environments_and_datasets(
    client, student_headers, admin_headers, uploaded_package
):
    approved = _approve_env(client, admin_headers, "sci", "1")
    pending = _approve_env(client, admin_headers, "sci", "2")
    ok = client.post(f"{API}/admin/packages/{approved}/approve", headers=admin_headers)
    assert ok.status_code == 200
    listed = client.get(f"{API}/packages", headers=student_headers, params={"kind": "environment"})
    assert listed.status_code == 200
    body = listed.json()
    assert [i["digest"] for i in body["items"]] == [approved] and body["total"] == 1
    assert pending not in listed.text
    assert body["items"][0]["python"] == "3.12" and body["items"][0]["platform"] == "win_amd64"
    assert "lock" not in body["items"][0]  # summaries only
    user_pkgs = client.get(f"{API}/packages", headers=student_headers, params={"kind": "package"})
    assert user_pkgs.status_code == 422  # private packages are never listed
    page = client.get(
        f"{API}/packages",
        headers=student_headers,
        params={"kind": "environment", "limit": 1, "offset": 1},
    )
    assert page.json()["items"] == []
    assert client.get(f"{API}/packages/policy", headers=student_headers).status_code == 200


def test_deployment_reports_whether_user_code_is_enabled(app, client, student_headers):
    assert client.get(f"{API}/deployment", headers=student_headers).json() == {
        "user_code_enabled": False
    }
    app.state.settings = app.state.settings.model_copy(update={"user_code_enabled": True})
    assert client.get(f"{API}/deployment", headers=student_headers).json()["user_code_enabled"]
    assert client.get(f"{API}/deployment").status_code == 401


def test_jobs_show_their_package(app, client, student_headers, uploaded_package):
    digest, _ = uploaded_package
    job = _package_job(app, client, student_headers, digest)
    assert job["package"] == digest
    catalog = client.post(
        f"{API}/jobs", headers=student_headers, json={"kind": "cpu", "total_units": 5}
    ).json()
    assert catalog["package"] is None


def test_log_cursor_pages_past_the_first_rows(app, client, student_headers):
    from udcs_controller.jobs.models import JobLog

    job = client.post(
        f"{API}/jobs", headers=student_headers, json={"kind": "cpu", "total_units": 5}
    ).json()
    with app.state.sessionmaker() as db:
        for i in range(250):
            db.add(
                JobLog(
                    job_id=uuid.UUID(job["id"]),
                    at=app.state.clock(),
                    attempt=1,
                    source="agent",
                    message=f"line {i}",
                )
            )
        db.commit()
    url = f"{API}/jobs/{job['id']}/logs"
    first = client.get(url, headers=student_headers).json()
    assert len(first) == 200
    rest = client.get(url, headers=student_headers, params={"after": first[-1]["id"]}).json()
    assert rest and all(r["id"] > first[-1]["id"] for r in rest)
    assert rest[-1]["message"] == "line 249"
    assert client.get(url, headers=student_headers, params={"after": rest[-1]["id"]}).json() == []


def test_output_manifest_rejects_a_file_directory_clash():
    from udcs_shared.packages import OutputManifest

    with pytest.raises(ValidationError, match="both a file and a directory"):
        OutputManifest.model_validate(
            {
                "attempt": 1,
                "files": [
                    {"path": "a", "sha256": sha(b"1"), "size": 1},
                    {"path": "a/b", "sha256": sha(b"2"), "size": 1},
                ],
            }
        )


# -- package execution (ADR 0003): contract, eligibility, fencing, failure classes -----------


def _report_line(job_id, attempt, state, **fields):
    return {"job_id": job_id, "attempt": attempt, "state": state, "units_done": 0, **fields}


def _sync_reports(client, node, reports, *, user_code=False):
    body = {
        "protocol_version": PROTOCOL_VERSION,
        "reports": reports,
        "capacity": {
            "accept": user_code,
            "slots": 1 if user_code else 0,
            "kinds": ["cpu"] if user_code else [],
            "memory_available_mb": 4096,
            "user_code": user_code,
            "python": "3.12" if user_code else None,
            "platform": "win_amd64" if user_code else None,
        },
    }
    response = client.post(f"{API}/agent/jobs/sync", headers=node, json=body)
    assert response.status_code == 200, response.text
    return response.json()


def _publish(client, node, job_id, attempt, files: dict[str, bytes]):
    for data in files.values():
        start = client.post(
            f"{API}/agent/blobs/uploads",
            headers=node,
            json={"sha256": sha(data), "size": len(data), "job_id": job_id, "attempt": attempt},
        )
        assert start.status_code == 200, start.text
        uid = start.json()["upload_id"]
        if uid and data:
            put = client.put(
                f"{API}/agent/blobs/uploads/{uid}",
                params={"offset": 0},
                content=data,
                headers={
                    **node,
                    CHUNK_SHA256_HEADER: sha(data),
                    CHUNK_RAW_SIZE_HEADER: str(len(data)),
                },
            )
            assert put.status_code == 200, put.text
        if uid:
            assert (
                client.post(f"{API}/agent/blobs/uploads/{uid}/complete", headers=node).status_code
                == 200
            )
    manifest = {
        "attempt": attempt,
        "files": [{"path": p, "sha256": sha(d), "size": len(d)} for p, d in sorted(files.items())],
    }
    done = client.put(f"{API}/agent/jobs/{job_id}/outputs", headers=node, json=manifest)
    assert done.status_code == 204, done.text
    from udcs_shared.packages import OutputManifest

    return OutputManifest.model_validate(manifest).digest()


def _result(exit_code, digest=None, files=0):
    return {"exit_code": exit_code, "outputs_sha256": digest, "files": files, "bytes": 0}


def test_package_jobs_carry_run_limits_not_catalog_units(
    app, client, student_headers, uploaded_package
):
    digest, _ = uploaded_package
    job = _package_job(app, client, student_headers, digest)
    assert job["total_units"] == 1 and job["exit_code"] is None
    with app.state.sessionmaker() as db:
        from udcs_controller.jobs.models import Job

        limits = db.get(Job, uuid.UUID(job["id"])).run_limits
    policy = app.state.settings.package_policy
    assert limits["max_runtime_seconds"] == min(3600, policy.max_runtime_seconds)
    assert limits["max_output_entries"] == policy.max_output_entries
    catalog = client.post(f"{API}/jobs", headers=student_headers, json={"kind": "cpu"})
    assert catalog.status_code == 422  # catalog jobs still need units


@pytest.mark.parametrize(
    ("allowed", "appcontainer", "python", "why"),
    [
        (False, True, "3.12", "not eligible"),
        (True, False, "3.12", "no verified AppContainer"),
        (True, True, "3.11", "Python mismatch"),
    ],
)
def test_incompatible_nodes_never_receive_package_jobs(
    app,
    client,
    student_headers,
    enroll,
    inventory_factory,
    uploaded_package,
    allowed,
    appcontainer,
    python,
    why,
):
    digest, _ = uploaded_package
    _package_job(app, client, student_headers, digest)
    _, node, _ = _eligible(
        app,
        enroll,
        inventory_factory,
        f"n-{python}-{allowed}-{appcontainer}",
        allowed=allowed,
        appcontainer=appcontainer,
    )
    body = _sync_reports(client, node, [], user_code=True)
    if python != "3.12":
        body = client.post(
            f"{API}/agent/jobs/sync",
            headers=node,
            json={
                "protocol_version": PROTOCOL_VERSION,
                "reports": [],
                "capacity": {
                    "accept": True,
                    "slots": 1,
                    "kinds": ["cpu"],
                    "memory_available_mb": 4096,
                    "user_code": True,
                    "python": python,
                    "platform": "win_amd64",
                },
            },
        ).json()
    assert body["assignments"] == [], why
    _, good, _ = _eligible(app, enroll, inventory_factory, f"good-{why[:5]}")
    assert len(_sync_reports(client, good, [], user_code=True)["assignments"]) == 1  # still queued


def test_environment_platform_and_approval_are_matched(
    app, client, student_headers, admin_headers, enroll, inventory_factory
):
    site = b"# numpy stand-in\n"
    _upload(client, admin_headers, site)
    env = {
        "schema_version": 1,
        "kind": "environment",
        "name": "sci",
        "version": "1",
        "python": "3.12",
        "lock": [{"name": "numpy", "version": "1.26.4"}],
        "platform": "linux_x86_64",
        "files": [{"path": "site/numpy.py", "sha256": sha(site), "size": len(site)}],
    }
    env_digest = client.post(f"{API}/packages", headers=admin_headers, json=env).json()["digest"]
    assert (
        client.post(f"{API}/admin/packages/{env_digest}/approve", headers=admin_headers).status_code
        == 200
    )
    main = b"import numpy\n"
    _upload(client, student_headers, main)
    body = _manifest(
        files=[{"path": "main.py", "sha256": sha(main), "size": len(main)}],
        environment=env_digest,
        requirements=[{"name": "numpy", "version": "1.26.4"}],
    )
    digest = client.post(f"{API}/packages", headers=student_headers, json=body).json()["digest"]
    _package_job(app, client, student_headers, digest)
    _, node, _ = _eligible(app, enroll, inventory_factory, "win-node")
    assert _sync_reports(client, node, [], user_code=True)["assignments"] == []  # wrong platform


def test_a_stale_attempt_cannot_publish_outputs_or_results(
    app, client, student_headers, enroll, inventory_factory, uploaded_package
):
    digest, _ = uploaded_package
    job = _package_job(app, client, student_headers, digest)
    _, old, _ = _eligible(app, enroll, inventory_factory, "old-node")
    [first] = _sync_reports(client, old, [], user_code=True)["assignments"]
    # The node vanishes: its lease is reaped and the job goes to another node.
    with app.state.sessionmaker() as db:
        from udcs_controller.jobs.models import Job
        from udcs_shared.jobs import JobState

        row = db.get(Job, uuid.UUID(job["id"]))
        row.state, row.node_id, row.lease_expires_at = JobState.QUEUED, None, None
        db.commit()
    _, new, _ = _eligible(app, enroll, inventory_factory, "new-node")
    [second] = _sync_reports(client, new, [], user_code=True)["assignments"]
    assert second["attempt"] == first["attempt"] + 1
    # The old attempt comes back and tries to publish.
    stale = client.post(
        f"{API}/agent/blobs/uploads",
        headers=old,
        json={
            "sha256": sha(b"forged"),
            "size": 6,
            "job_id": job["id"],
            "attempt": first["attempt"],
        },
    )
    assert stale.status_code == 409
    forged = {"attempt": first["attempt"], "files": []}
    assert (
        client.put(f"{API}/agent/jobs/{job['id']}/outputs", headers=old, json=forged).status_code
        == 409
    )
    response = _sync_reports(
        client,
        old,
        [_report_line(job["id"], first["attempt"], "completed", package_result=_result(0))],
    )
    assert job["id"] in response["cancel"]
    assert (
        client.get(f"{API}/jobs/{job['id']}", headers=student_headers).json()["state"] == "assigned"
    )
    # The current attempt finishes normally.
    out = _publish(client, new, job["id"], second["attempt"], {"r.txt": b"real"})
    _sync_reports(
        client,
        new,
        [
            _report_line(
                job["id"], second["attempt"], "completed", package_result=_result(0, out, 1)
            )
        ],
    )
    final = client.get(f"{API}/jobs/{job['id']}", headers=student_headers).json()
    assert final["state"] == "succeeded" and final["exit_code"] == 0


def test_a_result_must_name_the_outputs_this_attempt_reported(
    app, client, student_headers, enroll, inventory_factory, uploaded_package
):
    digest, _ = uploaded_package
    job = _package_job(app, client, student_headers, digest)
    _, node, _ = _eligible(app, enroll, inventory_factory, "named-node")
    [a] = _sync_reports(client, node, [], user_code=True)["assignments"]
    _publish(client, node, job["id"], a["attempt"], {"r.txt": b"real"})
    lie = _result(0, "f" * 64, 1)
    _sync_reports(
        client, node, [_report_line(job["id"], a["attempt"], "completed", package_result=lie)]
    )
    after = client.get(f"{API}/jobs/{job['id']}", headers=student_headers).json()
    assert after["state"] == "queued" and "different outputs" in after["error"]  # retried


def test_workload_failures_are_final_and_infrastructure_failures_retry(
    app, client, student_headers, enroll, inventory_factory, uploaded_package
):
    digest, _ = uploaded_package
    job = _package_job(app, client, student_headers, digest)
    _, node, _ = _eligible(app, enroll, inventory_factory, "fail-node")
    [a] = _sync_reports(client, node, [], user_code=True)["assignments"]
    _sync_reports(
        client,
        node,
        [
            _report_line(
                job["id"], a["attempt"], "failed", failure="infrastructure", error="staging failed"
            )
        ],
    )
    assert (
        client.get(f"{API}/jobs/{job['id']}", headers=student_headers).json()["state"] == "queued"
    )
    [b] = _sync_reports(client, node, [], user_code=True)["assignments"]
    _sync_reports(
        client,
        node,
        [
            _report_line(
                job["id"],
                b["attempt"],
                "failed",
                failure="workload",
                error="runtime limit exceeded (3600 s)",
            )
        ],
    )
    final = client.get(f"{API}/jobs/{job['id']}", headers=student_headers).json()
    assert final["state"] == "failed" and "runtime limit" in final["error"]

    job2 = _package_job(app, client, student_headers, digest)
    [c] = _sync_reports(client, node, [], user_code=True)["assignments"]
    _sync_reports(
        client,
        node,
        [_report_line(job2["id"], c["attempt"], "completed", package_result=_result(7))],
    )
    done = client.get(f"{API}/jobs/{job2['id']}", headers=student_headers).json()
    assert done["state"] == "failed" and done["exit_code"] == 7 and done["failures"] == 0


def test_cancel_during_result_upload_stops_publication(
    app, client, student_headers, enroll, inventory_factory, uploaded_package
):
    digest, _ = uploaded_package
    job = _package_job(app, client, student_headers, digest)
    _, node, _ = _eligible(app, enroll, inventory_factory, "cancel-node")
    [a] = _sync_reports(client, node, [], user_code=True)["assignments"]
    start = client.post(
        f"{API}/agent/blobs/uploads",
        headers=node,
        json={"sha256": sha(b"partial"), "size": 7, "job_id": job["id"], "attempt": a["attempt"]},
    )
    uid = start.json()["upload_id"]
    assert client.post(f"{API}/jobs/{job['id']}/cancel", headers=student_headers).status_code == 200
    put = client.put(
        f"{API}/agent/blobs/uploads/{uid}",
        params={"offset": 0},
        content=b"partial",
        headers={**node, CHUNK_SHA256_HEADER: sha(b"partial"), CHUNK_RAW_SIZE_HEADER: "7"},
    )
    assert put.status_code == 409
    forged = {"attempt": a["attempt"], "files": []}
    assert (
        client.put(f"{API}/agent/jobs/{job['id']}/outputs", headers=node, json=forged).status_code
        == 409
    )
    response = _sync_reports(client, node, [_report_line(job["id"], a["attempt"], "uploading")])
    assert job["id"] in response["cancel"]


def _report(hostname, *, runner="NT AUTHORITY\\SYSTEM (service)", version="10.0.22631", **fields):
    body = {
        "generated_at": "2026-01-05T08:00:00Z",
        "hostname": hostname,
        "os_release": "11",
        "os_version": version,
        "build": 22631,
        "agent_version": "0.1.0",
        "runner": runner,
        "appcontainer": True,
        "integrity_rid": 0x1000,
        "privileges": ["SeChangeNotifyPrivilege"],
        "coverage": {"filesystem": 10},
        "findings": [
            {"category": "filesystem", "target": "C:\\Program Files", "access": "list"},
            {"category": "pipe", "target": "epmapper", "access": "connect"},
        ],
    }
    body.update(fields)
    return body


def test_node_eligibility_follows_the_operator_procedure(
    app, client, student_headers, admin_headers, enroll, inventory_factory, clock
):
    """Grant needs: admin, ACTIVE, verified AppContainer, and a passing SYSTEM-context
    exposure audit of the node's current image, re-judged by the controller."""
    body, _, _ = enroll(inventory_factory(hostname="audit-node", appcontainer=True))
    node = body["node_id"]
    audits = f"{API}/admin/nodes/{node}/exposure-audits"
    grant = f"{API}/admin/nodes/{node}/user-code"
    payload = {"allowed": True, "reason": "lab image reviewed"}
    assert client.post(grant, headers=student_headers, json=payload).status_code == 403
    assert (
        client.post(audits, headers=student_headers, json=_report("audit-node")).status_code == 403
    )
    refused = client.post(grant, headers=admin_headers, json=payload)
    assert refused.status_code == 409 and "no exposure audit" in refused.text

    # A report claiming "passed" with a violation inside is judged again here.
    lying = _report(
        "audit-node",
        findings=[{"category": "network", "target": "1.1.1.1:443", "access": "connect"}],
        passed=True,
    )
    assert client.post(audits, headers=admin_headers, json=lying).status_code == 422  # extra field
    del lying["passed"]
    clock.advance(seconds=1)
    recorded = client.post(audits, headers=admin_headers, json=lying)
    assert recorded.status_code == 201 and recorded.json()["passed"] is False
    assert "violations" in client.post(grant, headers=admin_headers, json=payload).text

    clock.advance(seconds=1)
    future = client.post(
        audits,
        headers=admin_headers,
        json=_report("audit-node", generated_at="2027-01-01T00:00:00Z"),
    )
    assert future.status_code == 422 and "future" in future.text
    wrong_host = client.post(audits, headers=admin_headers, json=_report("elsewhere"))
    assert wrong_host.status_code == 422
    client.post(
        audits, headers=admin_headers, json=_report("audit-node", runner="Admin (elevated)")
    )
    assert "SYSTEM" in client.post(grant, headers=admin_headers, json=payload).text
    clock.advance(seconds=1)
    client.post(audits, headers=admin_headers, json=_report("audit-node", version="10.0.19045"))
    wrong_image = client.post(grant, headers=admin_headers, json=payload)
    assert wrong_image.status_code == 409 and "latest audit is of image" in wrong_image.text

    clock.advance(seconds=1)
    ok = client.post(audits, headers=admin_headers, json=_report("audit-node"))
    assert ok.status_code == 201 and ok.json()["passed"] is True
    made = client.post(grant, headers=admin_headers, json=payload)
    assert made.status_code == 200, made.text
    out = made.json()
    assert out["user_code_allowed"] and out["user_code_ready"]
    assert out["user_code_image"] == "11|10.0.22631"
    history = client.get(audits, headers=admin_headers).json()
    assert len(history) == 4 and history[0]["passed"] is True  # wrong-host refused
    actions = client.get(
        f"{API}/admin/audit-events", headers=admin_headers, params={"limit": 50}
    ).text
    for action in (
        "node.exposure_audit_recorded",
        "node.user_code_refused",
        "node.user_code_changed",
    ):
        assert action in actions
    assert "lab image reviewed" in actions


def test_grant_needs_an_active_node_with_a_verified_appcontainer(
    app, client, admin_headers, enroll, inventory_factory
):
    body, _, _ = enroll(inventory_factory(hostname="plain-node", appcontainer=False))
    client.post(
        f"{API}/admin/nodes/{body['node_id']}/exposure-audits",
        headers=admin_headers,
        json=_report("plain-node"),
    )
    refused = client.post(
        f"{API}/admin/nodes/{body['node_id']}/user-code",
        headers=admin_headers,
        json={"allowed": True, "reason": "try"},
    )
    assert refused.status_code == 409 and "verified AppContainer" in refused.text


def test_revocation_and_reimaging_stop_running_package_jobs(
    app, client, student_headers, admin_headers, enroll, inventory_factory, uploaded_package
):
    digest, _ = uploaded_package
    job = _package_job(app, client, student_headers, digest)
    body, node, _ = _eligible(app, enroll, inventory_factory, "revoke-node")
    [a] = _sync_reports(client, node, [], user_code=True)["assignments"]
    revoked = client.post(
        f"{API}/admin/nodes/{body['node_id']}/user-code",
        headers=admin_headers,
        json={"allowed": False, "reason": "incident 42"},
    )
    assert revoked.status_code == 200 and not revoked.json()["user_code_allowed"]
    # The node cannot fetch more of the package or publish anything...
    closure = client.get(
        f"{API}/agent/jobs/{job['id']}/package", headers=node, params={"attempt": a["attempt"]}
    )
    assert closure.status_code == 409 and "not eligible" in closure.text
    # ...and at its next sync the run is cancelled there and requeued for a fit node.
    response = _sync_reports(client, node, [_report_line(job["id"], a["attempt"], "running")])
    assert job["id"] in response["cancel"]
    after = client.get(f"{API}/jobs/{job['id']}", headers=student_headers).json()
    assert after["state"] == "queued"

    # Reimaging: a new OS image in the inventory suspends eligibility, audited as SYSTEM.
    body2, node2, _ = _eligible(app, enroll, inventory_factory, "reimage-node")
    reimaged = inventory_factory(hostname="reimage-node", appcontainer=True).model_copy(
        update={
            "os": inventory_factory(hostname="reimage-node").os.model_copy(
                update={"version": "10.0.26100"}
            )
        }
    )
    put = client.put(
        f"{API}/agent/inventory",
        headers=node2,
        json={"inventory": reimaged.model_dump(mode="json")},
    )
    assert put.status_code == 204
    state = client.get(f"{API}/admin/nodes/{body2['node_id']}", headers=admin_headers).json()
    assert state["user_code_allowed"] is False
    events = client.get(
        f"{API}/admin/audit-events",
        headers=admin_headers,
        params={"action": "node.user_code_suspended"},
    ).json()
    assert events and events[0]["actor_type"] == "system"


def test_switching_the_controller_flag_off_stops_running_package_jobs(
    app, client, student_headers, enroll, inventory_factory, uploaded_package
):
    digest, _ = uploaded_package
    job = _package_job(app, client, student_headers, digest)
    _, node, _ = _eligible(app, enroll, inventory_factory, "flag-node")
    [a] = _sync_reports(client, node, [], user_code=True)["assignments"]
    app.state.settings = app.state.settings.model_copy(update={"user_code_enabled": False})
    response = _sync_reports(client, node, [_report_line(job["id"], a["attempt"], "running")])
    assert job["id"] in response["cancel"]
    assert (
        client.get(f"{API}/jobs/{job['id']}", headers=student_headers).json()["state"] == "queued"
    )


def test_a_requeue_clears_the_previous_attempts_outputs(
    app, client, student_headers, enroll, inventory_factory, uploaded_package
):
    digest, _ = uploaded_package
    job = _package_job(app, client, student_headers, digest)
    _, node, _ = _eligible(app, enroll, inventory_factory, "clear-node")
    [a] = _sync_reports(client, node, [], user_code=True)["assignments"]
    _publish(client, node, job["id"], a["attempt"], {"old.txt": b"attempt one"})
    _sync_reports(
        client,
        node,
        [_report_line(job["id"], a["attempt"], "failed", failure="infrastructure", error="lost")],
    )
    assert (
        client.get(f"{API}/jobs/{job['id']}/outputs", headers=student_headers).json()["outputs"]
        is None
    )
    [b] = _sync_reports(client, node, [], user_code=True)["assignments"]
    _sync_reports(
        client,
        node,
        [_report_line(job["id"], b["attempt"], "completed", package_result=_result(0))],
    )
    final = client.get(f"{API}/jobs/{job['id']}", headers=student_headers).json()
    assert final["state"] == "succeeded"
    assert (
        client.get(f"{API}/jobs/{job['id']}/outputs", headers=student_headers).json()["outputs"]
        is None
    )


def test_package_checkpoints_are_opaque_and_restored_on_reassignment(
    app, client, student_headers, enroll, inventory_factory, uploaded_package
):
    import base64
    import hashlib

    digest, _ = uploaded_package
    job = _package_job(app, client, student_headers, digest)
    _, node, _ = _eligible(app, enroll, inventory_factory, "ckpt-node")
    [a] = _sync_reports(client, node, [], user_code=True)["assignments"]
    payload = b"\x00opaque package state\xff"
    upload = {
        "attempt": a["attempt"],
        "version": 1,
        "units_done": 0,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "payload_b64": base64.b64encode(payload).decode(),
    }
    url = f"{API}/agent/jobs/{job['id']}/checkpoint"
    assert client.put(url, headers=node, json=upload).status_code == 204
    claims_units = dict(upload, version=2, units_done=5)
    assert client.put(url, headers=node, json=claims_units).status_code == 422
    with app.state.sessionmaker() as db:
        from udcs_controller.jobs.models import Job
        from udcs_shared.jobs import JobState

        row = db.get(Job, uuid.UUID(job["id"]))
        row.state, row.node_id = JobState.QUEUED, None
        db.commit()
    _, other, _ = _eligible(app, enroll, inventory_factory, "ckpt-node-2")
    [b] = _sync_reports(client, other, [], user_code=True)["assignments"]
    assert b["checkpoint"]["sha256"] == upload["sha256"]


def test_grant_needs_an_active_node(app, client, admin_headers, enroll, inventory_factory):
    body, _, _ = enroll(inventory_factory(hostname="maint-node", appcontainer=True))
    node = body["node_id"]
    client.post(
        f"{API}/admin/nodes/{node}/exposure-audits",
        headers=admin_headers,
        json=_report("maint-node"),
    )
    moved = client.post(
        f"{API}/admin/nodes/{node}/state",
        headers=admin_headers,
        json={"admin_state": "maintenance"},
    )
    assert moved.status_code == 200
    refused = client.post(
        f"{API}/admin/nodes/{node}/user-code",
        headers=admin_headers,
        json={"allowed": True, "reason": "try"},
    )
    assert refused.status_code == 409 and "only ACTIVE" in refused.text


def test_a_grant_for_another_image_is_not_honoured(
    app, client, student_headers, admin_headers, enroll, inventory_factory, uploaded_package
):
    """Defence in depth beside the automatic suspension: a stored grant whose image no
    longer matches the node's never schedules work, and the node shows why."""
    from udcs_controller.nodes.models import Node

    digest, _ = uploaded_package
    _package_job(app, client, student_headers, digest)
    body, node, _ = _eligible(app, enroll, inventory_factory, "stale-grant-node")
    with app.state.sessionmaker() as db:
        db.get(Node, uuid.UUID(body["node_id"])).user_code_image = "11|10.0.19045"
        db.commit()
    assert _sync_reports(client, node, [], user_code=True)["assignments"] == []
    shown = client.get(f"{API}/admin/nodes/{body['node_id']}", headers=admin_headers).json()
    assert "differs from the audited" in shown["user_code_blocked"]


# -- slow clients must not hold database connections ------------------------------------------


class _ConnectionSpy:
    """Wraps the app and notes how many pooled database connections are out whenever the
    server is waiting on the client: asking for request body, or sending response bytes. A
    slow client can stretch either wait for as long as it likes, and the default pool holds
    only 15 connections."""

    def __init__(self, app) -> None:
        self.app = app
        self.held = 0
        self.at_receive: list[int] = []
        self.at_send: list[int] = []
        event.listen(app.state.engine, "checkout", self._checkout)
        event.listen(app.state.engine, "checkin", self._checkin)

    def _checkout(self, *_) -> None:
        self.held += 1

    def _checkin(self, *_) -> None:
        self.held -= 1

    async def __call__(self, scope, receive, send):
        async def recording_receive():
            self.at_receive.append(self.held)
            return await receive()

        async def recording_send(message):
            if message["type"] == "http.response.body":
                self.at_send.append(self.held)
            await send(message)

        await self.app(scope, recording_receive, recording_send)


def _put_through(spy: _ConnectionSpy, url: str, headers: dict, data: bytes):
    return TestClient(spy).put(
        url,
        params={"offset": 0},
        content=data,
        headers={**headers, CHUNK_SHA256_HEADER: sha(data)},
    )


def test_a_slow_chunk_upload_holds_no_database_connection(app, client, student_headers):
    data = b"a chunk that takes its time"
    start = client.post(
        f"{API}/blobs/uploads",
        headers=student_headers,
        json={"sha256": sha(data), "size": len(data)},
    ).json()
    spy = _ConnectionSpy(app)
    put = _put_through(spy, f"{API}/blobs/uploads/{start['upload_id']}", student_headers, data)
    assert put.status_code == 200 and put.json()["received"] == len(data)
    assert spy.at_receive and set(spy.at_receive + spy.at_send) == {0}


def test_a_slow_node_chunk_upload_holds_no_database_connection(
    app, client, student_headers, enroll, inventory_factory, uploaded_package
):
    digest, _ = uploaded_package
    job, node, attempt = _assigned(
        app, client, student_headers, enroll, inventory_factory, digest, "slow-node"
    )
    data = b"an output on a slow link"
    start = client.post(
        f"{API}/agent/blobs/uploads",
        headers=node,
        json={"sha256": sha(data), "size": len(data), "job_id": job["id"], "attempt": attempt},
    ).json()
    spy = _ConnectionSpy(app)
    put = _put_through(spy, f"{API}/agent/blobs/uploads/{start['upload_id']}", node, data)
    assert put.status_code == 200 and put.json()["received"] == len(data)
    assert spy.at_receive and set(spy.at_receive + spy.at_send) == {0}


def test_a_slow_download_holds_no_database_connection(app, client, student_headers):
    data = b"a result someone reads slowly"
    _upload(client, student_headers, data)
    spy = _ConnectionSpy(app)
    response = TestClient(spy).get(f"{API}/blobs/{sha(data)}", headers=student_headers)
    assert response.status_code == 200 and response.content == data
    assert spy.at_send and set(spy.at_send) == {0}


def _limits(app, **policy):
    app.state.settings = app.state.settings.model_copy(
        update={"package_policy_json": json.dumps({"chunk_bytes": 65536, **policy})}
    )


def test_only_an_administrator_uploads_files_above_the_file_limit(
    client, student_headers, admin_headers, app
):
    _limits(app, max_file_bytes=1000, max_environment_file_bytes=4000)
    large, too_large = b"L" * 3000, b"X" * 4001

    def begin(headers, data):
        return client.post(
            f"{API}/blobs/uploads", headers=headers, json={"sha256": sha(data), "size": len(data)}
        )

    assert begin(student_headers, large).status_code == 413
    assert begin(admin_headers, too_large).status_code == 413
    _upload(client, admin_headers, large)

    def register(**fields):
        manifest = _manifest(
            files=[{"path": "lib.dll", "sha256": sha(large), "size": len(large)}], **fields
        )
        return client.post(f"{API}/packages", headers=admin_headers, json=manifest)

    # Holding the blob does not let it into anything but an environment.
    refused = register(kind="dataset", entry=None)
    assert refused.status_code == 422 and "file over 1000 bytes" in refused.text
    env = register(
        kind="environment",
        entry=None,
        lock=[{"name": "a", "version": "1"}],
        platform="win_amd64",
    )
    assert env.status_code == 201, env.text


def test_a_large_environment_file_may_exceed_the_transfer_limit_only_in_proportion(
    client, admin_headers, app
):
    _limits(app, max_file_bytes=1000, max_environment_file_bytes=100_000, max_transfer_bytes=1000)
    data = bytes(range(256)) * 16  # 4096 bytes, sent uncompressed
    uid = _start(client, admin_headers, data)["upload_id"]
    assert _put(client, admin_headers, uid, 0, data).status_code == 200
    # Retried chunks count too: the session is bounded at exactly size plus a quarter.
    assert _put(client, admin_headers, uid, 0, data[:1024]).status_code == 200  # 5120 in all
    assert _put(client, admin_headers, uid, 0, data[:1]).status_code == 413
    # An ordinary file keeps the configured limit.
    _limits(app, max_file_bytes=8000, max_transfer_bytes=1000)
    small = data[::-1]
    uid = _start(client, admin_headers, small)["upload_id"]
    assert _put(client, admin_headers, uid, 0, small).status_code == 413


def test_publishing_does_not_query_once_per_file(client, student_headers, app):
    """A PyTorch environment has 16,000 files: a query or two for each of them took
    longer than the client waits."""
    files = []
    for i in range(40):
        data = f"file {i}".encode()
        _upload(client, student_headers, data)
        files.append({"path": f"f{i}.py", "sha256": sha(data), "size": len(data)})
    files.sort(key=lambda f: f["path"])
    manifest = _manifest(files=files, entry={"script": "f0.py"})
    engine = app.state.sessionmaker.kw["bind"]
    queries: list[str] = []
    seen = lambda *args: queries.append(args[2])  # noqa: E731
    event.listen(engine, "before_cursor_execute", seen)
    try:
        response = client.post(f"{API}/packages", headers=student_headers, json=manifest)
    finally:
        event.remove(engine, "before_cursor_execute", seen)
    assert response.status_code == 201, response.text
    assert len(queries) < 30, len(queries)


# -- batched ownership check ------------------------------------------------------------------


def _check(client, headers, *blobs):
    return client.post(
        f"{API}/blobs/check",
        headers=headers,
        json={"blobs": [{"sha256": s, "size": n} for s, n in blobs]},
    )


def _ref(data: bytes) -> tuple[str, int]:
    return sha(data), len(data)


def test_the_check_reports_only_what_the_caller_holds(client, student_headers, make_user, login):
    """Someone else's blob and one nobody has are answered alike: no existence oracle."""
    mine, theirs, absent = b"mine" * 9, b"theirs" * 9, b"absent" * 9
    make_user("other@uni.edu", role=Role.STUDENT)
    other = login("other@uni.edu")
    _upload(client, student_headers, mine)
    _upload(client, other, theirs)
    response = _check(client, student_headers, _ref(mine), _ref(theirs), _ref(absent))
    assert response.status_code == 200, response.text
    assert response.json() == {"owned": [sha(mine)]}
    assert _check(client, other, _ref(mine)).json() == {"owned": []}


def test_the_check_reads_no_row_about_a_blob_the_caller_does_not_hold(
    client, student_headers, make_user, login, app, monkeypatch
):
    """Joining `blobs` first did more work for a hash somebody else holds than for one
    nobody has: a difference in time, 500 hashes at once, is an existence oracle too."""
    theirs = b"theirs" * 9
    make_user("other@uni.edu", role=Role.STUDENT)
    _upload(client, login("other@uni.edu"), theirs)
    engine = app.state.sessionmaker.kw["bind"]
    statements: list[str] = []
    looked_up: list[str] = []
    monkeypatch.setattr(app.state.blob_store, "exists", lambda s: looked_up.append(s) or True)
    seen = lambda *args: statements.append(args[2])  # noqa: E731
    event.listen(engine, "before_cursor_execute", seen)
    try:
        response = _check(client, student_headers, _ref(theirs), _ref(b"absent"))
    finally:
        event.remove(engine, "before_cursor_execute", seen)
    assert response.json() == {"owned": []}
    assert looked_up == []
    assert any("blob_owners" in s for s in statements)
    assert not [s for s in statements if re.search(r"\bblobs\b", s)]


def test_the_check_needs_the_size_and_the_stored_file(client, student_headers, app):
    data = b"z" * 100
    _upload(client, student_headers, data)
    assert _check(client, student_headers, (sha(data), 99)).json() == {"owned": []}
    app.state.blob_store.path(sha(data)).unlink()
    assert _check(client, student_headers, _ref(data)).json() == {"owned": []}


def test_the_check_creates_nothing_and_leaves_resuming_alone(client, student_headers, app):
    data = b"A" * 1000 + b"B" * 1000
    uid = _start(client, student_headers, data)["upload_id"]
    assert _put(client, student_headers, uid, 0, data[:1000]).status_code == 200
    with app.state.sessionmaker() as db:
        before = db.query(BlobUpload).count()
    for _ in range(3):
        assert _check(client, student_headers, _ref(data)).json() == {"owned": []}
    with app.state.sessionmaker() as db:
        assert db.query(BlobUpload).count() == before
    again = _start(client, student_headers, data)
    assert again["upload_id"] == uid and again["received"] == 1000


def test_the_check_keeps_the_upload_size_limit_of_the_callers_role(client, student_headers, app):
    """Holding a blob above the limit (a demoted administrator) does not skip the 413."""
    data = b"y" * 3000
    _upload(client, student_headers, data)
    _limits(app, max_file_bytes=2000)
    assert _check(client, student_headers, _ref(data)).json() == {"owned": []}


@pytest.mark.parametrize(
    "body",
    [
        {"blobs": []},
        {"blobs": [{"sha256": "0" * 64, "size": 1}] * 501},
        {"blobs": [{"sha256": "nope", "size": 1}]},
        {"blobs": [{"sha256": "0" * 64 + "\n", "size": 1}]},  # it names a file in the store
        {"blobs": [{"sha256": "../" * 21 + "a", "size": 1}]},
        {"blobs": [{"sha256": "0" * 64, "size": -1}]},
        {"blobs": [{"sha256": "0" * 64, "size": 1, "owner": "x"}]},
        {},
    ],
)
def test_the_check_is_bounded(client, student_headers, body):
    response = client.post(f"{API}/blobs/check", headers=student_headers, json=body)
    assert response.status_code == 422, response.text
    assert len(response.content) < 4096, "a refusal must not echo a whole batch"


def test_the_check_needs_a_credential(client):
    assert _check(client, {}, ("0" * 64, 1)).status_code == 401


def test_the_check_does_not_query_once_per_blob(client, student_headers, app):
    engine = app.state.sessionmaker.kw["bind"]
    queries: list[str] = []
    seen = lambda *args: queries.append(args[2])  # noqa: E731
    event.listen(engine, "before_cursor_execute", seen)
    try:
        response = _check(client, student_headers, *[(sha(bytes([i])), 1) for i in range(200)])
    finally:
        event.remove(engine, "before_cursor_execute", seen)
    assert response.status_code == 200 and len(queries) < 8, len(queries)
