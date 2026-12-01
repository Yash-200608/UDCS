"""Network access for gang ranks (ADR 0005 section 3): the hook points M6c fills in.

M6b only places gangs; it opens nothing. Today both hooks are deliberate no-ops, so a
gang rank's AppContainer still has no network capability and no firewall rule exists:
ranks on different machines cannot reach each other until M6c lands (catalog test gangs
do not communicate, and two agents on one PC need a loopback exemption, ADR 0005).

M6c contract, so the call sites need no change:
- `prepare_gang_network(job_id, gang)` runs before a rank's workload is started (and
  again if the start request is re-sent): add the one inbound rule for this rank (its
  AppContainer package SID, the gang's peer addresses only, a name derived from the job
  id) and grant `privateNetworkClientServer` to that container. It must be idempotent.
  If the rule cannot be installed it raises GangNetworkError; the caller then fails
  the rank as an infrastructure failure, which requeues the gang.
- `release_gang_network(job_id)` runs on every end path (the run ended, failed before
  starting, was cancelled, acknowledged, or replaced by a newer attempt): remove the
  rule and the capability. It must be idempotent and must not raise.
- Agent start-up must also remove leftover rules with the UDCS prefix (M6c).
"""

from __future__ import annotations

import logging

from udcs_shared.jobs import GangInfo

logger = logging.getLogger(__name__)


class GangNetworkError(Exception):
    """The per-rank network access could not be set up (M6c)."""


def prepare_gang_network(job_id: str, gang: GangInfo) -> None:
    """No-op until M6c (see the module docstring)."""
    logger.debug(
        "gang network for job %s: rank %s of %s, port %s (M6c: not opened yet)",
        job_id,
        gang.rank,
        gang.world_size,
        gang.my_port,
    )


def release_gang_network(job_id: str) -> None:
    """No-op until M6c (see the module docstring)."""
    logger.debug("gang network for job %s released (M6c: nothing was opened)", job_id)
