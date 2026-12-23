"""Gang scheduling (ADR 0005 section 2, M6b): offer, form, deliver, abort.

A gang is a job group whose N ranks (ordinary `jobs` rows with `gang = true`) run at the
same time, each on a different node, or not at all. The ordinary scheduler never claims
a rank. Instead:

1. Offer. A syncing node with a free slot that could run a rank of a queued gang records
   an offer (gang_offers) instead of claiming anything. A node holds one offer at a time.
2. Form. When fresh offers exist from N distinct eligible nodes (with the same GPU model
   for GPU gangs), one transaction claims all N rank rows, each to a different offering
   node, increments `gang_attempt` and fixes the rendezvous. Never a partial claim.
3. Deliver. A claimed rank is sent in its node's sync responses until the node reports
   it (`delivered`). The "node no longer has this job" sweep and the lease reaper leave
   undelivered ranks alone; a gang whose ranks are not all delivered within the
   formation timeout is released back to the queue (not a failure).
4. Abort. Any rank that fails for an infrastructure reason, is evicted, is lost by its
   node, loses its lease or whose node leaves ACTIVE requeues the whole gang (every rank,
   finished ones included), capped by gang_max_requeues. A workload failure fails the
   group. The group succeeds only when every rank succeeded in one gang attempt.

Lock order (PostgreSQL; SQLite serializes writers and ignores row locks):
    job_groups rows (ascending id)  ->  jobs rows  ->  gang_offers rows
A transaction that touches a group's tasks locks the group row first. Paths that find
their rows while already holding job locks (candidate selection, the lease reaper,
the formation timeout, formation itself inside a sync) take group locks with SKIP
LOCKED only, so they never wait while holding a job lock. Rank rows are only ever locked
by a holder of their group's lock (the ordinary scheduler excludes them), so waiting for
a rank row while holding its group cannot be part of a cycle. Offer rows of other nodes
are locked with SKIP LOCKED; a node's own offer rows only by its own sync.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import uuid
from datetime import datetime

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.orm import Session

from udcs_controller.config import Settings
from udcs_controller.jobs.models import GangOffer, Job, JobGroup
from udcs_controller.nodes.models import Node
from udcs_shared.agent_api import NodeAdminState
from udcs_shared.jobs import (
    TERMINAL_GROUP_STATES,
    TERMINAL_JOB_STATES,
    GangInfo,
    GroupMode,
    GroupState,
    JobAssignment,
    JobState,
    NodeJobCapacity,
)
from udcs_shared.protection import WorkloadClass

logger = logging.getLogger(__name__)

ACTIVE = (JobState.ASSIGNED, JobState.RUNNING)
_GANG_OWNERS = 32  # owners whose queued gangs are looked at per offering sync

# Rendezvous addresses must be private unicast (RFC 1918, unique local): a rank port is
# never offered to, or learned from, a routable or link-local address.
_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)


# -- small helpers --------------------------------------------------------------------------


def observed_address(address: str | None) -> str | None:
    """The node address peers will dial: a bare IP the controller saw, or None. A host
    name (or nothing) cannot be used for a rendezvous, so such a node does not offer."""
    if not address:
        return None
    try:
        return str(ipaddress.ip_address(address))
    except ValueError:
        return None


def is_private_unicast(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip.version == net.version and ip in net for net in _PRIVATE_NETWORKS)


def gpu_model(node: Node) -> str:
    """What "the same GPU model" compares (ADR 0005: the inventory GPU name). A node with
    several GPUs matches only an identical set."""
    if node.inventory is None:
        return ""
    names = [str(g.get("name", "")) for g in node.inventory.inventory.get("gpus", []) or []]
    return " + ".join(sorted(names))


def gpu_model_key(node: Node) -> str:
    """The stored and compared form of gpu_model: a fixed-length digest (the inventory
    name has no length bound that fits a column)."""
    return hashlib.sha256(gpu_model(node).encode("utf-8")).hexdigest()


def lock_group(db: Session, group_id: uuid.UUID, *, wait: bool) -> JobGroup | None:
    """Lock a group row and load it fresh. `wait=False` is SKIP LOCKED: None if busy."""
    query = (
        select(JobGroup).where(JobGroup.id == group_id).execution_options(populate_existing=True)
    )
    query = query.with_for_update() if wait else query.with_for_update(skip_locked=True)
    return db.scalars(query).first()


def _ranks(db: Session, group: JobGroup) -> list[Job]:
    """Every rank of a gang, locked, in rank order. The caller holds the group lock."""
    return list(
        db.scalars(
            select(Job)
            .where(Job.group_id == group.id)
            .order_by(Job.task_index)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()
    )


def _clear_offers(db: Session, group_id: uuid.UUID) -> None:
    db.execute(delete(GangOffer).where(GangOffer.group_id == group_id))


def gang_info(group: JobGroup, rank: int) -> GangInfo:
    rendezvous = group.rendezvous or {}
    ranks = rendezvous["ranks"]
    return GangInfo(
        group_id=group.id,
        gang_attempt=rendezvous["gang_attempt"],
        rank=rank,
        world_size=rendezvous["world_size"],
        master_addr=rendezvous["master_addr"],
        master_port=rendezvous["master_port"],
        my_port=ranks[rank]["port"],
        peers=[r["address"] for r in ranks],
    )


def _assignment(db: Session, job: Job, group: JobGroup) -> JobAssignment:
    from udcs_controller.jobs.service import _checkpoint_ref, spec_of

    return JobAssignment(
        job_id=job.id,
        attempt=job.attempt,
        spec=spec_of(job, task_count=group.task_count),
        checkpoint=_checkpoint_ref(db, job),
        gang=gang_info(group, job.task_index),
    )


# -- eligibility ------------------------------------------------------------------------------


def _eligible(
    db: Session,
    node: Node,
    capacity: NodeJobCapacity,
    rank: Job,
    *,
    memory_left: int,
    settings: Settings,
) -> bool:
    """Could this node run this gang's rank now? The same rules as the ordinary
    scheduler (kind backed by the inventory, memory, package compatibility), plus the
    switches a gang needs: user code and gang networking for package gangs, the test
    setting for catalog."""
    from udcs_controller.jobs.service import _node_has_gpu, memory_need, package_mismatch

    if rank.kind not in capacity.kinds:
        return False
    if rank.kind == WorkloadClass.GPU and not _node_has_gpu(node):
        return False
    if memory_need(rank) > memory_left:
        return False
    if rank.package_digest is None:
        return settings.gang_allow_catalog
    if not (settings.user_code_enabled and capacity.user_code):
        return False
    if not capacity.gang_network:
        return False  # a package rank needs a node that confines its network to its peers
    return package_mismatch(db, node, capacity, rank, settings) is None


def _other_gang_groups(db: Session, node_id: uuid.UUID) -> set[uuid.UUID]:
    """Gang groups with an active (assigned or running, delivered or not) rank on the node.
    Two gangs never share a node: their ranks would share one network identity."""
    return set(
        db.scalars(
            select(Job.group_id).where(
                Job.node_id == node_id, Job.gang.is_(True), Job.state.in_(ACTIVE)
            )
        ).all()
    )


def _hosts(
    db: Session, rank: Job, node: Node, *, now: datetime, settings: Settings, cache: dict
) -> dict[str, int]:
    """Nodes that could really host a rank of this kind of gang: ACTIVE, heard from
    recently (the syncing node always counts), for a package gang user-code fit and the
    latest advertised gang networking, for a GPU gang a GPU. Returned per GPU model key
    (one bucket "" for gangs that ignore the GPU model). Cached per call."""
    from udcs_controller.jobs.service import _node_has_gpu
    from udcs_controller.nodes.service import user_code_unfit

    package = rank.package_digest is not None
    gpu = rank.kind == WorkloadClass.GPU
    key = (package, gpu)
    if key not in cache:
        query = select(Node).where(
            Node.admin_state == NodeAdminState.ACTIVE,
            or_(Node.id == node.id, Node.last_heartbeat_at >= now - settings.offline_after),
        )
        if package:
            query = query.where(Node.user_code_allowed.is_(True), Node.gang_network.is_(True))
        counts: dict[str, int] = {}
        for host in db.scalars(query).all():
            if package and (
                not settings.user_code_enabled or user_code_unfit(host, settings) is not None
            ):
                continue
            if gpu and not _node_has_gpu(host):
                continue
            model = gpu_model_key(host) if gpu else ""
            counts[model] = counts.get(model, 0) + 1
        cache[key] = counts
    return cache[key]


def _could_form(
    db: Session,
    rank: Job,
    size: int,
    node: Node,
    *,
    now: datetime,
    settings: Settings,
    cache: dict,
) -> bool:
    """Are there at least `size` nodes (with this node's GPU model for GPU gangs) that
    could hold a rank? Only then may an offer reserve a slot, so a gang larger than its
    pool cannot keep nodes idle forever."""
    counts = _hosts(db, rank, node, now=now, settings=settings, cache=cache)
    if rank.kind == WorkloadClass.GPU:
        return counts.get(gpu_model_key(node), 0) >= size
    return counts.get("", 0) >= size


def _considered_gangs(db: Session, running_by_owner, settings: Settings) -> list[JobGroup]:
    """Queued gangs to look at: fair share per owner *before* any limit (owners ranked by
    highest priority queued, fewest running, oldest gang) and at most the per-owner cap of
    each owner's own gangs, so one owner's gangs cannot hide another's."""
    owners = db.execute(
        select(JobGroup.owner_id, func.max(JobGroup.priority), func.min(JobGroup.created_at))
        .where(JobGroup.mode == GroupMode.GANG, JobGroup.state == GroupState.QUEUED)
        .group_by(JobGroup.owner_id)
    ).all()
    owners.sort(key=lambda r: (-r[1], running_by_owner[r[0]], r[2], str(r[0])))
    groups: list[JobGroup] = []
    for owner_id, _top, _oldest in owners[:_GANG_OWNERS]:
        groups.extend(
            db.scalars(
                select(JobGroup)
                .where(
                    JobGroup.mode == GroupMode.GANG,
                    JobGroup.state == GroupState.QUEUED,
                    JobGroup.owner_id == owner_id,
                )
                .order_by(JobGroup.priority.desc(), JobGroup.created_at.asc(), JobGroup.id.asc())
                .limit(settings.max_queued_gangs_per_user)
            ).all()
        )
    return groups


# -- offers and formation ---------------------------------------------------------------------


def offer(
    db: Session,
    node: Node,
    capacity: NodeJobCapacity,
    *,
    address: str | None,
    now: datetime,
    settings: Settings,
    slots: int,
    memory_mb: int,
    running_by_owner,
) -> tuple[list[JobAssignment], int, int]:
    """Offer this node for the best queued gang it can run, and form that gang if the
    offer completes it. Returns (this node's new rank assignments, slots used or
    reserved, memory used or reserved); the rest of the offer goes to ordinary jobs."""
    address = observed_address(address)
    if slots < 1 or address is None:
        db.execute(delete(GangOffer).where(GangOffer.node_id == node.id))
        return [], 0, 0
    # Package gangs get network access (M6c), so their rendezvous addresses must be private
    # unicast. Catalog gangs (test/demo only) open no network and never dial each other.
    networkable = is_private_unicast(address)
    groups = _considered_gangs(db, running_by_owner, settings)
    first_ranks = {
        job.group_id: job
        for job in db.scalars(
            select(Job).where(Job.group_id.in_([g.id for g in groups]), Job.task_index == 0)
        ).all()
    }
    # Same fair share as ordinary jobs: priority, then owners with fewer running jobs.
    ordered = sorted(
        (g for g in groups if g.id in first_ranks),
        key=lambda g: (-g.priority, running_by_owner[g.owner_id], g.created_at, str(g.id)),
    )
    cache: dict = {}
    busy = _other_gang_groups(db, node.id)
    chosen = next(
        (
            g
            for g in ordered
            if first_ranks[g.id].state == JobState.QUEUED
            and (networkable or first_ranks[g.id].package_digest is None)
            and busy <= {g.id}  # never beside an active rank of a different gang
            and _eligible(
                db, node, capacity, first_ranks[g.id], memory_left=memory_mb, settings=settings
            )
            # Only a gang that can form at all: never reserve a slot for one that cannot.
            and _could_form(
                db,
                first_ranks[g.id],
                g.task_count,
                node,
                now=now,
                settings=settings,
                cache=cache,
            )
        ),
        None,
    )
    # One offer per node: a new one replaces the others, so two gangs never both count
    # this node's single reserved slot.
    db.execute(
        delete(GangOffer).where(
            GangOffer.node_id == node.id,
            *([GangOffer.group_id != chosen.id] if chosen is not None else []),
        )
    )
    if chosen is None:
        return [], 0, 0
    rank = first_ranks[chosen.id]
    existing = db.get(GangOffer, (chosen.id, node.id), with_for_update=True)
    if existing is None:
        db.add(
            GangOffer(
                group_id=chosen.id,
                node_id=node.id,
                offered_at=now,
                expires_at=now + settings.gang_offer_ttl,
                address=address,
                gpu_model=gpu_model_key(node),
            )
        )
    else:
        existing.offered_at = now
        existing.expires_at = now + settings.gang_offer_ttl
        existing.address = address
        existing.gpu_model = gpu_model_key(node)
    db.flush()
    from udcs_controller.jobs.service import memory_need

    formed = _form(db, chosen.id, node, now=now, settings=settings)
    if formed:
        return formed, len(formed), memory_need(rank) * len(formed)
    return [], 1, memory_need(rank)  # keep a slot free for the rank this node offered


def _free_port(db: Session, node_id: uuid.UUID, settings: Settings) -> int | None:
    """The lowest gang port not used by an active gang rank on this node."""
    rows = db.execute(
        select(Job.task_index, JobGroup.rendezvous)
        .join(JobGroup, JobGroup.id == Job.group_id)
        .where(Job.node_id == node_id, Job.gang.is_(True), Job.state.in_(ACTIVE))
    ).all()
    used = {
        rendezvous["ranks"][index]["port"]
        for index, rendezvous in rows
        if rendezvous and index is not None and index < len(rendezvous.get("ranks", []))
    }
    return next((port for port in settings.gang_ports if port not in used), None)


def _form(
    db: Session, group_id: uuid.UUID, me: Node, *, now: datetime, settings: Settings
) -> list[JobAssignment]:
    """Claim every rank of the gang at once if enough distinct eligible nodes offer.
    Returns the syncing node's assignment (it is always rank 0 when it takes part)."""
    from udcs_controller.nodes.service import user_code_unfit

    group = lock_group(db, group_id, wait=False)
    if group is None or group.state != GroupState.QUEUED or group.mode != GroupMode.GANG:
        return []
    size = group.task_count
    offers = db.scalars(
        select(GangOffer)
        .where(GangOffer.group_id == group.id, GangOffer.expires_at > now)
        .with_for_update(skip_locked=True)
    ).all()
    if len(offers) < size:
        return []
    ranks = _ranks(db, group)
    if len(ranks) != size or any(r.state != JobState.QUEUED for r in ranks):
        return []
    networked = ranks[0].package_digest is not None  # M6c gives package gangs a network
    usable: list[tuple[GangOffer, Node, int]] = []
    for item in offers:
        node = db.get(Node, item.node_id)
        if node is None or node.admin_state != NodeAdminState.ACTIVE:
            continue
        if networked and not is_private_unicast(item.address):
            continue  # out of policy: never a rendezvous address
        if ranks[0].package_digest is not None and user_code_unfit(node, settings):
            continue
        if not _other_gang_groups(db, node.id) <= {group.id}:
            continue  # an active rank of a different gang is there
        port = _free_port(db, node.id, settings)
        if port is None:
            continue  # every gang port of that node is in use
        usable.append((item, node, port))
    # The syncing node first (it learns its rank in this very response), then the
    # freshest offers: the nodes most recently heard from. One rank per address: two
    # nodes behind one address cannot both be dialed.
    usable.sort(key=lambda e: (e[1].id != me.id, -e[0].offered_at.timestamp(), str(e[1].id)))
    seen_addresses: set[str] = set()
    distinct: list[tuple[GangOffer, Node, int]] = []
    for entry in usable:
        if not networked:
            distinct.append(entry)  # catalog gangs never dial each other: no address rule
        elif entry[0].address not in seen_addresses:
            seen_addresses.add(entry[0].address)
            distinct.append(entry)
    # Homogeneity: GPU gangs only on one GPU model; other kinds ignore the GPU.
    buckets: dict[str, list[tuple[GangOffer, Node, int]]] = {}
    for entry in distinct:
        model = (entry[0].gpu_model or "") if ranks[0].kind == WorkloadClass.GPU else ""
        buckets.setdefault(model, []).append(entry)
    mine = next(
        (m for m, items in buckets.items() if any(n.id == me.id for _o, n, _p in items)), None
    )
    full = [m for m, items in buckets.items() if len(items) >= size]
    if not full:
        return []
    model = mine if mine in full else max(full, key=lambda m: (len(buckets[m]), m))
    picked = buckets[model][:size]  # already in preference order

    attempt = group.gang_attempt + 1
    placement = [
        {"rank": index, "node_id": str(node.id), "address": item.address, "port": port}
        for index, (item, node, port) in enumerate(picked)
    ]
    for job, (_item, node, _port) in zip(ranks, picked, strict=True):
        claimed = db.execute(
            update(Job)
            .where(Job.id == job.id, Job.state == JobState.QUEUED)
            .values(
                state=JobState.ASSIGNED,
                node_id=node.id,
                attempt=Job.attempt + 1,
                assigned_at=now,
                lease_expires_at=now + settings.job_lease,
                updated_at=now,
                error=None,
                delivered=False,
            )
            .execution_options(synchronize_session=False)
        )
        if claimed.rowcount != 1:
            # Impossible while the group and its rank rows are locked; never half a gang.
            raise RuntimeError(f"gang {group.id}: rank {job.task_index} changed during formation")
    group.gang_attempt = attempt
    group.rendezvous = {
        "gang_attempt": attempt,
        "world_size": size,
        "master_rank": 0,
        "master_node_id": placement[0]["node_id"],
        "master_addr": placement[0]["address"],
        "master_port": placement[0]["port"],
        "formed_at": now.isoformat(),
        "ranks": placement,
    }
    group.state = GroupState.RUNNING
    group.updated_at = now
    # This gang's offers are consumed. Other offers of the chosen nodes are not touched
    # here: a node replaces its own offers in its own sync (one per node), and deleting
    # another node's rows could wait on that node's sync while it waits on ours.
    _clear_offers(db, group.id)
    from udcs_controller.jobs.service import add_log

    mine_out: list[JobAssignment] = []
    for job in ranks:
        db.refresh(job)
        where = placement[job.task_index]
        add_log(
            db,
            job,
            # Rank and port only: job logs reach non-managers, node addresses must not.
            f"gang attempt {attempt} formed: rank {job.task_index} of {size}, "
            f"port {where['port']} (master port {placement[0]['port']})",
            at=now,
        )
        if job.node_id == me.id:
            mine_out.append(_assignment(db, job, group))
    logger.info(
        "gang formed",
        extra={"group_id": str(group.id), "gang_attempt": attempt, "world_size": size},
    )
    return mine_out


def withdraw(db: Session, node: Node) -> None:
    """A node that offers no new work withdraws its offer (its own rows only)."""
    db.execute(delete(GangOffer).where(GangOffer.node_id == node.id))


def deliver(
    db: Session, node: Node, capacity: NodeJobCapacity, *, limit: int, settings: Settings
) -> tuple[list[JobAssignment], int]:
    """Ranks claimed for this node that it has not reported yet, and the memory they
    take. Sent again on every sync until the node reports them (a lost response must not
    lose a rank); the agent treats a repeated assignment of the same attempt as already
    accepted. A package rank is held back while the node may not run user code; if that
    lasts, the formation timeout releases the gang."""
    from udcs_controller.jobs.service import memory_need
    from udcs_controller.nodes.service import user_code_unfit

    rows = db.scalars(
        select(Job)
        .where(
            Job.node_id == node.id,
            Job.gang.is_(True),
            Job.state == JobState.ASSIGNED,
            Job.delivered.is_(False),
        )
        .order_by(Job.assigned_at, Job.id)
        .limit(limit)
    ).all()
    out: list[JobAssignment] = []
    need = 0
    for job in rows:
        if job.package_digest is not None and (
            not capacity.user_code
            or not capacity.gang_network
            or user_code_unfit(node, settings) is not None
        ):
            continue
        group = db.get(JobGroup, job.group_id)
        if group is not None and group.rendezvous:
            out.append(_assignment(db, job, group))
            need += memory_need(job)
    return out, need


# -- release, requeue, failure ---------------------------------------------------------------


def _reset_rank(db: Session, job: Job, *, now: datetime, count_requeue: bool) -> None:
    """Back to queued for the next gang attempt, keeping the queue position. Like an
    ordinary requeue, outputs and results belong to the attempt that made them."""
    from udcs_controller.jobs.models import JobCheckpoint

    if count_requeue:
        job.requeues += 1
    job.state = JobState.QUEUED
    job.node_id = None
    job.lease_expires_at = None
    job.assigned_at = None
    job.finished_at = None
    job.delivered = True  # nothing pending: only a claimed rank awaits delivery
    checkpoint = db.get(JobCheckpoint, job.id)
    job.units_done = checkpoint.units_done if checkpoint is not None else 0
    job.local_state = None
    job.last_report_at = None
    job.cpu_seconds = 0.0
    job.memory_bytes = 0
    job.output_manifest = None
    job.exit_code = None
    job.result = None
    job.updated_at = now


def release_stale(db: Session, *, now: datetime, settings: Settings) -> int:
    """Release formed gangs with a rank still undelivered after the formation timeout:
    every rank back to queued, offers cleared. Not a failure, so nothing is counted."""
    cutoff = now - settings.gang_formation_timeout
    group_ids = db.scalars(
        select(Job.group_id)
        .where(
            Job.gang.is_(True),
            Job.state == JobState.ASSIGNED,
            Job.delivered.is_(False),
            Job.assigned_at < cutoff,
        )
        .distinct()
    ).all()
    from udcs_controller.jobs.service import add_log

    released = 0
    for group_id in sorted(group_ids):
        group = lock_group(db, group_id, wait=False)  # never wait: see the lock order
        if group is None or group.state in TERMINAL_GROUP_STATES:
            continue
        ranks = _ranks(db, group)
        late = [
            r
            for r in ranks
            if r.state == JobState.ASSIGNED
            and not r.delivered
            and r.assigned_at is not None
            and r.assigned_at < cutoff
        ]
        if not late:
            continue
        group.gang_releases += 1
        if group.gang_releases > settings.gang_max_releases:
            _fail_gang(
                db,
                group,
                ranks,
                late[0],
                now=now,
                error=(
                    f"gang released too often ({settings.gang_max_releases} formation "
                    f"timeouts: rank {late[0].task_index} never received by its node)"
                ),
            )
            released += 1
            continue
        reason = (
            f"gang attempt {group.gang_attempt} released: rank "
            f"{', '.join(str(r.task_index) for r in late)} not received by its node within "
            f"{settings.gang_formation_timeout_seconds} s (not a failure)"
        )
        for rank in ranks:
            if rank.state not in (JobState.FAILED, JobState.CANCELLED):
                _reset_rank(db, rank, now=now, count_requeue=False)
            add_log(db, rank, reason, at=now)
        group.rendezvous = None
        group.state = GroupState.QUEUED
        group.updated_at = now
        _clear_offers(db, group.id)
        logger.info("gang released", extra={"group_id": str(group.id)})
        released += 1
    return released


def _fail_gang(
    db: Session, group: JobGroup, ranks: list[Job], culprit: Job, *, now: datetime, error: str
) -> None:
    """Fail the group: the culprit rank fails, the others are cancelled. The caller holds
    the group lock and every rank row."""
    from udcs_controller.jobs.service import _close_group, _finish, add_log

    _clear_offers(db, group.id)
    for rank in ranks:
        if rank.state in TERMINAL_JOB_STATES:
            continue
        if rank.id == culprit.id:
            _finish(db, rank, JobState.FAILED, now=now, error=error, update_group=False)
            add_log(db, rank, f"failed: {error}", at=now)
        else:
            _finish(db, rank, JobState.CANCELLED, now=now, update_group=False)
            add_log(db, rank, f"cancelled: {error}", at=now)
    _close_group(group, GroupState.FAILED, now=now)


def requeue_gang(
    db: Session, culprit: Job, *, now: datetime, reason: str, settings: Settings
) -> None:
    """A rank stopped for a reason that is not its own code: stop and requeue the whole
    gang. The caller holds the group lock (lock order) and the culprit's row lock."""
    from udcs_controller.jobs.service import add_log

    group = db.get(JobGroup, culprit.group_id)
    if group is None or group.state in TERMINAL_GROUP_STATES:
        return
    ranks = _ranks(db, group)
    group.gang_requeues += 1
    _clear_offers(db, group.id)
    if group.gang_requeues > settings.gang_max_requeues:
        error = f"gang requeued too often (last: rank {culprit.task_index}: {reason})"
        _fail_gang(db, group, ranks, culprit, now=now, error=error)
        return
    note = (
        f"gang attempt {group.gang_attempt} stopped: rank {culprit.task_index}: {reason}; "
        f"whole gang requeued ({group.gang_requeues} of {settings.gang_max_requeues})"
    )
    for rank in ranks:
        if rank.state in (JobState.FAILED, JobState.CANCELLED):
            continue  # cannot happen in a live gang; never resurrect a finished rank
        _reset_rank(db, rank, now=now, count_requeue=True)
        add_log(db, rank, f"requeued: {note}", at=now)
    group.rendezvous = None
    group.state = GroupState.QUEUED
    group.updated_at = now
    logger.info("gang requeued", extra={"group_id": str(group.id), "requeues": group.gang_requeues})


def reap_expired(db: Session, *, now: datetime, settings: Settings) -> int:
    """Delivered ranks whose lease expired requeue their gang. Undelivered ranks are left
    to the formation timeout. Group locks are taken with SKIP LOCKED (see the lock order)."""
    group_ids = db.scalars(
        select(Job.group_id)
        .where(
            Job.gang.is_(True),
            Job.state.in_(ACTIVE),
            Job.delivered.is_(True),
            Job.lease_expires_at < now,
        )
        .distinct()
    ).all()
    count = 0
    for group_id in sorted(group_ids):
        group = lock_group(db, group_id, wait=False)
        if group is None or group.state in TERMINAL_GROUP_STATES:
            continue
        expired = [
            r
            for r in _ranks(db, group)
            if r.state in ACTIVE
            and r.delivered
            and r.lease_expires_at is not None
            and r.lease_expires_at < now
        ]
        if expired:
            requeue_gang(
                db,
                expired[0],
                now=now,
                reason="lease expired (node unreachable)",
                settings=settings,
            )
            count += 1
    return count


def offers_count(db: Session, group_ids: list[uuid.UUID], *, now: datetime) -> dict[uuid.UUID, int]:
    if not group_ids:
        return {}
    rows = db.execute(
        select(GangOffer.group_id, func.count())
        .where(GangOffer.group_id.in_(group_ids), GangOffer.expires_at > now)
        .group_by(GangOffer.group_id)
    ).all()
    return {gid: n for gid, n in rows}
