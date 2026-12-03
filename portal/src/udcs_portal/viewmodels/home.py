"""Home: stat tiles from `/resources/summary`, the pool hero, and recent activity.

* G1 (spec §7): while `utilization.suppressed` is true (or the block is missing or
  malformed: fail closed), pool activity tiles show only "Pool activity appears once
  at least {k} computers report". Otherwise they show the controller's already-rounded
  values labelled "about". No per-node value is ever read.
* Recent activity uses fixed wording per recognised log event (no raw log text, no node
  identity, no attribution to a person); unrecognised lines are left out.
* The hero's cyan link counts only the viewer's own live, non-stale jobs (spec §3).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from udcs_portal.svg.iso import Scene, pool_scene
from udcs_portal.viewmodels.jobs import JobRow, job_href, job_row
from udcs_portal.viewmodels.journey import (
    Journey,
    LogEvent,
    build_journey,
    cancelled_text,
    is_live,
    job_facts,
    parse_logs,
    report_staleness,
)
from udcs_web_common.viewmodels.format import (
    TimeText,
    as_int,
    clean_text,
    format_bytes,
    format_count,
    format_relative,
    format_time,
)

ACTIVITY_LIMIT = 8
FRESHNESS_NOTE = "As of the last report from each computer (about every 15 s)."
UNAVAILABLE = "Not available right now"
_SUPPRESSED = "Pool activity appears once at least {k} computers report"


@dataclass(frozen=True)
class StatTile:
    key: str  # cores | memory | gpus | cpu_use | memory_use | occupancy
    label: str
    value: str | None  # None: no value to show (suppressed or unavailable)
    detail: str | None = None
    note: str | None = None  # the suppressed text, freshness note or "Not available"
    hidden: bool = False  # the "Hidden on small pools" variant (G1 suppressed)


@dataclass(frozen=True)
class ActivityItem:
    job_name: str
    href: str | None
    text: str
    when: str  # relative
    time: TimeText | None
    icon: str


@dataclass(frozen=True)
class HomeView:
    available: bool  # the summary request succeeded
    headline: str
    scene: Scene | None  # None when the summary is unavailable (no invented counts)
    tiles: list[StatTile]
    platform_caption: str | None  # "8 cores \u00b7 15.6 GiB memory \u00b7 1 GPU"
    pending_text: str | None  # pending approvals, text only (spec §3)
    activity: list[ActivityItem]
    own_live: int


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _count(value: object) -> int:
    return max(0, as_int(value))


def _percent(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return max(0, min(100, round(value)))


def _gpu_models(summary: dict) -> str | None:
    models = summary.get("gpu_models")
    if not isinstance(models, list):
        return None
    parts = []
    for model in models[:6]:
        model = _dict(model)
        name = clean_text(model.get("name"), 60)
        if name:
            parts.append(f"{_count(model.get('count')) or 1} x {name}")
    return ", ".join(parts) or None


def _capacity_tiles(summary: dict | None) -> list[StatTile]:
    if summary is None:
        return [
            StatTile("cores", "Processor cores", None, note=UNAVAILABLE),
            StatTile("memory", "Free memory", None, note=UNAVAILABLE),
            StatTile("gpus", "GPUs", None, note=UNAVAILABLE),
        ]
    gpus = _count(summary.get("gpu_count"))
    gpu_detail = _gpu_models(summary) if gpus else "None reported"
    gpu_use = _dict(_dict(summary.get("utilization")).get("gpu"))
    if gpus and gpu_use.get("suppressed") is False:
        percent = _percent(gpu_use.get("total_percent"))
        if percent is not None:
            gpu_detail = f"{gpu_detail or 'GPUs'}; about {percent}% in use"
    return [
        StatTile(
            "cores",
            "Processor cores",
            format_count(_count(summary.get("total_logical_cores"))),
            detail="On computers online now",
        ),
        StatTile(
            "memory",
            "Free memory",
            format_bytes(_count(summary.get("available_memory_bytes"))),
            detail=f"of {format_bytes(_count(summary.get('total_memory_bytes')))} online",
        ),
        StatTile("gpus", "GPUs", format_count(gpus), detail=gpu_detail),
    ]


def _activity_tiles(summary: dict | None) -> list[StatTile]:
    labels = {
        "cpu_use": "Processor use",
        "memory_use": "Memory use",
        "occupancy": "Lab computers in use",
    }
    if summary is None:
        return [StatTile(key, label, None, note=UNAVAILABLE) for key, label in labels.items()]
    use = _dict(summary.get("utilization"))
    k = as_int(use.get("k"), 5)
    k = k if 1 <= k <= 10_000 else 5
    if use.get("suppressed") is not False:  # missing or malformed: fail closed
        text = _SUPPRESSED.format(k=k)
        return [StatTile(key, label, None, note=text, hidden=True) for key, label in labels.items()]
    tiles = []
    for key, block in (("cpu_use", "cpu"), ("memory_use", "memory")):
        part = _dict(use.get(block))
        total, udcs = _percent(part.get("total_percent")), _percent(part.get("udcs_percent"))
        if total is None:
            tiles.append(StatTile(key, labels[key], None, note="Not reported"))
            continue
        detail = f"UDCS about {udcs}%" if udcs is not None else None
        tiles.append(
            StatTile(key, labels[key], f"about {total}%", detail=detail, note=FRESHNESS_NOTE)
        )
    occupancy = _dict(use.get("occupancy"))
    in_use, of_nodes = occupancy.get("in_use_locally"), occupancy.get("of_nodes")
    if isinstance(in_use, int) and isinstance(of_nodes, int) and of_nodes > 0:
        tiles.append(
            StatTile(
                "occupancy",
                labels["occupancy"],
                f"about {_count(in_use)}",
                detail=f"of about {_count(of_nodes)} lab computers are in use by people right now",
                note=FRESHNESS_NOTE,
            )
        )
    else:
        tiles.append(StatTile("occupancy", labels["occupancy"], None, note="Not reported"))
    return tiles


def stat_tiles(summary: dict | None) -> list[StatTile]:
    """Capacity tiles (cores, free memory, GPUs) then the G1 activity tiles."""
    summary = summary if isinstance(summary, dict) else None
    return _capacity_tiles(summary) + _activity_tiles(summary)


def platform_caption(summary: dict | None) -> str | None:
    if not isinstance(summary, dict):
        return None
    cores = _count(summary.get("total_logical_cores"))
    gpus = _count(summary.get("gpu_count"))
    memory = format_bytes(_count(summary.get("total_memory_bytes")))
    gpu_text = f"{gpus} GPU" if gpus == 1 else f"{format_count(gpus)} GPUs"
    return f"{format_count(cores)} cores \u00b7 {memory} memory \u00b7 {gpu_text}"


def pending_text(summary: dict | None) -> str | None:
    if not isinstance(summary, dict):
        return None
    pending = _count(summary.get("pending_nodes"))
    if not pending:
        return None
    if pending == 1:
        return "1 computer is waiting for approval"
    return f"{format_count(pending)} computers are waiting for approval"


def hero_headline(summary: dict | None) -> str:
    """The hero's headline from the real counts only (no placeholder numbers)."""
    if not isinstance(summary, dict):
        return "Pool status is not available right now"
    online = _count(summary.get("online_nodes"))
    total = online + _count(summary.get("maintenance_nodes")) + _count(summary.get("offline_nodes"))
    if total == 0:
        return "No lab computers have joined the pool yet"
    if online == 0:
        return "No lab computers are online right now"
    if online == 1:
        return "1 lab computer is pooled for your research"
    return f"{format_count(online)} lab computers are pooled for your research"


def own_live_jobs(jobs: object, *, now: datetime, report_interval_s: int = 15) -> int:
    """The viewer's jobs that are running live and not stale (drives the cyan link)."""
    count = 0
    for job in jobs if isinstance(jobs, list) else ():
        if not isinstance(job, dict):
            continue
        f = job_facts(job)
        stale, _ = report_staleness(f.state, f.last_report_at, now, report_interval_s)
        count += is_live(f.state, f.local_state, stale=stale)
    return count


def hero_scene(summary: dict | None, own_live: int) -> Scene | None:
    if not isinstance(summary, dict):
        return None
    return pool_scene(
        _count(summary.get("online_nodes")),
        _count(summary.get("maintenance_nodes")),
        _count(summary.get("offline_nodes")),
        own_live,
    )


# -- recent activity -------------------------------------------------------------------------

_EVICTING_TEXT = {
    "memory_critical": "Stopping to free memory",
    "memory_budget": "Stopping: over its memory limit",
    "long_pause": "Stopping after a long pause",
}
_FIXED_TEXT = {
    "submitted": ("Submitted", "plus"),
    "running": ("Started running on a lab machine", "player-play"),
    "started": ("Work started on the lab machine", "player-play"),
    "paused": ("Paused on the lab machine", "player-pause"),
    "resumed": ("Resumed on the lab machine", "player-play"),
    "deadline_kill": ("Stopped before its progress was saved", "alert-triangle"),
    "evicted_checkpointed": ("Stopped for now, progress saved", "alert-triangle"),
    "evicted_killed": ("Stopped for now", "alert-triangle"),
    "completed": ("Work finished on the lab machine", "checks"),
    "start_failed": ("Could not start on the lab machine", "alert-triangle"),
    "succeeded": ("Succeeded", "circle-check"),
    "failed": ("Failed", "circle-x"),
    "requeued": ("Back in the queue", "refresh"),
}


def activity_text(event: LogEvent, viewer: str | None = None) -> tuple[str, str] | None:
    """(text, icon) for a recognised event, in the allowed wording only."""
    if event.kind in _FIXED_TEXT:
        return _FIXED_TEXT[event.kind]
    if event.kind == "assigned":
        n = f" (attempt {event.number})" if event.number else ""
        return f"Assigned to a lab machine{n}", "clock"
    if event.kind == "evicting":
        return _EVICTING_TEXT.get(event.text, "Stopping for now"), "alert-triangle"
    if event.kind == "exited":
        return f"Stopped with exit code {event.number}", "alert-triangle"
    if event.kind == "continued":
        return f"Continued from {format_count(event.units or 0)} units", "refresh"
    if event.kind == "attempt_failed":
        return f"Attempt {event.number} failed", "alert-triangle"
    if event.kind == "cancelled":
        return cancelled_text(clean_text(event.text, 64), viewer), "x"
    return None


def recent_activity(
    jobs: object,
    logs_by_job: dict[str, list[dict] | None],
    *,
    now: datetime,
    limit: int = ACTIVITY_LIMIT,
    viewer: str | None = None,
) -> list[ActivityItem]:
    """The latest recognised events across these jobs, newest first."""
    collected: list[tuple[LogEvent, dict]] = []
    for job in jobs if isinstance(jobs, list) else ():
        if not isinstance(job, dict):
            continue
        logs = logs_by_job.get(str(job.get("id")))
        if not logs:
            continue
        collected.extend((event, job) for event in parse_logs(logs))
    collected.sort(key=lambda pair: (pair[0].at, pair[0].id), reverse=True)
    items = []
    for event, job in collected:
        mapped = activity_text(event, viewer)
        if mapped is None:
            continue
        name = clean_text(job.get("name"), 60) or "Untitled job"
        items.append(
            ActivityItem(
                job_name=name,
                href=job_href(job.get("id")),
                text=mapped[0],
                when=format_relative(event.at, now),
                time=format_time(event.at),
                icon=mapped[1],
            )
        )
        if len(items) >= limit:
            break
    return items


def build_home(
    summary: dict | None,
    jobs: object,
    logs_by_job: dict[str, list[dict] | None],
    *,
    now: datetime,
    report_interval_s: int = 15,
    running_jobs: object = None,
    viewer: str | None = None,
) -> HomeView:
    """Everything Home shows. `summary=None` means the summary request failed.
    `running_jobs`, when given, is the viewer's running jobs (not only the recent
    ones shown in "Your work"), so the hero's live link reflects all of their work."""
    summary = summary if isinstance(summary, dict) else None
    live_source = running_jobs if isinstance(running_jobs, list) else jobs
    own_live = own_live_jobs(live_source, now=now, report_interval_s=report_interval_s)
    return HomeView(
        available=summary is not None,
        headline=hero_headline(summary),
        scene=hero_scene(summary, own_live),
        tiles=stat_tiles(summary),
        platform_caption=platform_caption(summary),
        pending_text=pending_text(summary),
        activity=recent_activity(jobs, logs_by_job, now=now, viewer=viewer),
        own_live=own_live,
    )


@dataclass(frozen=True)
class WorkCard:
    row: JobRow
    journey: Journey


def work_cards(
    jobs: object,
    logs_by_job: dict[str, list[dict] | None],
    *,
    now: datetime,
    report_interval_s: int = 15,
    viewer: str | None = None,
) -> list[WorkCard]:
    """One compact journey card per job. Missing logs (None) still give a sensible card."""
    cards = []
    for job in jobs if isinstance(jobs, list) else ():
        if not isinstance(job, dict):
            continue
        logs = logs_by_job.get(str(job.get("id")))
        cards.append(
            WorkCard(
                row=job_row(job, now=now, report_interval_s=report_interval_s),
                journey=build_journey(
                    job, logs, now=now, report_interval_s=report_interval_s, viewer=viewer
                ),
            )
        )
    return cards
