"""Glue between the pipelines and the playground service.

Everything ephemeral-specific that the rest of the app needs lives here, so the existing
modules only gain one-line, flag-guarded calls:

    enabled()                     is ephemeral mode on?
    check_trigger(scanners, ...)  reject a trigger that cannot get a playground (HTTP-agnostic)
    begin_run(run_id, scanners)   early acquire at trigger time, so boot overlaps ingestion
    ensure_ready(...)             called by run_fixer: acquire if needed (queueing when full),
                                  wait until ready, return the lease
    release_run / release_if_run_done / sweep / release_all

With PLAYGROUND_MODE=static (the default) nothing here does anything.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from typing import Any

from . import persistence as db
from .config import PlaygroundConfig, load_config_from_settings
from .labs import labs_for_scanners
from .provider import Ec2AmiProvider
from .service import CapacityError, PlaygroundError, PlaygroundService

logger = logging.getLogger(__name__)

# A package in one of these statuses will not be touched by SA-4 or a reviewer again.
TERMINAL_PACKAGE_STATUSES = ("fixed", "rolled_back", "fix_failed", "rejected", "review_rejected")

QUEUE_WAIT_MAX_S = 1800
QUEUE_POLL_S = 10

_service: PlaygroundService | None = None
_service_lock = threading.Lock()
_run_locks: dict[str, threading.Lock] = {}
_run_locks_guard = threading.Lock()


class TriggerRejected(RuntimeError):
    """The trigger cannot get a playground. `status_code` says whether to retry (409) or not (400)."""

    def __init__(self, message: str, status_code: int):
        super().__init__(message)
        self.status_code = status_code


def config() -> PlaygroundConfig:
    return load_config_from_settings()


def enabled() -> bool:
    return config().enabled


def get_service() -> PlaygroundService:
    """One service per process: it holds boto3 clients and a Supabase client."""
    global _service  # noqa: PLW0603
    with _service_lock:
        if _service is None:
            cfg = config()
            _service = PlaygroundService(cfg, db.get_client(), Ec2AmiProvider(cfg))
        return _service


def _run_lock(run_id: str) -> threading.Lock:
    with _run_locks_guard:
        return _run_locks.setdefault(run_id, threading.Lock())


# ------------------------------------------------------------------ trigger time
def check_trigger(scanners: list[str], *, needs_capacity: bool) -> None:
    """Raise TriggerRejected when a pipeline run could not get a playground.

    Unsupported scanners are refused up front (400), so a user does not wait through ingestion
    and planning to learn that the fix stage cannot run. A full house is refused (409) only for
    runs that would take a playground right away; HITL runs take theirs at the first approval.
    """
    _labs, unsupported = labs_for_scanners(scanners)
    if unsupported:
        raise TriggerRejected(
            f"{', '.join(unsupported)} cannot run in ephemeral playgrounds yet "
            "(the serverless lab is not part of the playground image).",
            400,
        )
    if needs_capacity:
        svc = get_service()
        if svc.active_count() >= svc.cfg.max_leases:
            raise TriggerRejected(
                f"All {svc.cfg.max_leases} remediation playgrounds are in use. "
                "Try again in a few minutes.",
                409,
            )


def begin_run(run_id: str, scanners: list[str]) -> None:
    """Best-effort early acquire so the instance boots while ingestion and planning run.

    Never raises: if this fails, ensure_ready acquires again (and queues if needed) when the
    fix stage starts.
    """
    try:
        labs, _unsupported = labs_for_scanners(scanners)
        get_service().acquire(run_id, labs=labs)
    except Exception:  # noqa: BLE001
        logger.warning("early playground acquire failed for run %s", run_id, exc_info=True)


# ----------------------------------------------------------------------- fix time
def scanners_for_run(sb: Any, run_id: str, fallback: list[str]) -> list[str]:
    """Scanners the run was triggered with (agent_runs.targets.scanners), else the fallback."""
    try:
        rows = sb.table("agent_runs").select("targets").eq("run_id", run_id).limit(1).execute().data
        scanners = ((rows or [{}])[0].get("targets") or {}).get("scanners") or []
        if scanners:
            return list(scanners)
    except Exception:  # noqa: BLE001
        logger.warning("could not read targets for run %s", run_id, exc_info=True)
    return list(fallback)


def ensure_ready(
    *,
    run_id: str,
    sb: Any,
    fallback_scanners: list[str],
    emit_fn: Callable[..., None],
    wait_max_s: int = QUEUE_WAIT_MAX_S,
    poll_s: float = QUEUE_POLL_S,
    sleep: Callable[[float], None] = time.sleep,
) -> dict:
    """Return the run's ready playground lease, creating or waiting for it as needed.

    When every slot is taken the call queues (polling) for up to `wait_max_s`, so an approved
    package waits for a free slot instead of failing.
    """
    svc = get_service()
    with _run_lock(run_id):
        lease = svc.get_lease(run_id)
        if lease is None:
            labs, unsupported = labs_for_scanners(scanners_for_run(sb, run_id, fallback_scanners))
            if unsupported:
                raise PlaygroundError(
                    f"{', '.join(unsupported)} cannot run in ephemeral playgrounds yet"
                )
            waited = 0.0
            told_user = False
            while True:
                try:
                    lease = svc.acquire(run_id, labs=labs)
                    break
                except CapacityError:
                    if waited >= wait_max_s:
                        raise
                    if not told_user:
                        told_user = True
                        _emit(
                            emit_fn,
                            run_id,
                            f"⏳ All {svc.cfg.max_leases} playgrounds are in use. This fix is "
                            f"queued and will start when one is free (up to {wait_max_s}s).",
                        )
                    sleep(poll_s)
                    waited += poll_s
        if lease["status"] != "ready":
            _emit(emit_fn, run_id, "🧪 Preparing an isolated playground for this run…")
            lease = svc.wait_ready(run_id)
            _emit(
                emit_fn,
                run_id,
                f"✓ Playground ready ({lease.get('instance_id')}, prefix {lease.get('name_prefix')})",
            )
        svc.touch(run_id)
        return lease


def _emit(
    emit_fn: Callable[..., None] | None, run_id: str, message: str, agent: str = "sub-agent-4"
) -> None:
    if emit_fn is None:
        return
    try:
        emit_fn(run_id, agent, "MESSAGE", message)
    except Exception:  # noqa: BLE001, S110
        pass


def planning_instance(run_id: str | None, emit_fn: Callable[..., None] | None = None) -> str | None:
    """Instance SA-3 should read target files from, or None to use the static baseline.

    In ephemeral mode a run that already has a playground (automatic pipelines claim one at
    trigger time) is planned against that playground: it is pristine and it is exactly the
    machine the fix will run on, so plan and fix see the same bytes. Runs without one (HITL
    pre-approval takes its playground only at the first approval) keep the static baseline.
    Never creates a playground.
    """
    if not run_id or not enabled():
        return None
    svc = get_service()
    if svc.get_lease(run_id) is None:
        return None
    with _run_lock(run_id):
        lease = svc.get_lease(run_id)
        if lease is None:
            return None
        if lease["status"] != "ready":
            _emit(
                emit_fn,
                run_id,
                "🧪 Waiting for this run's playground to plan against it…",
                agent="sub-agent-3",
            )
            try:
                lease = svc.wait_ready(run_id)
            except Exception as e:
                _emit(
                    emit_fn,
                    run_id,
                    f"⚠ Playground not ready for planning ({e}); planning "
                    "continues without the live file.",
                    agent="sub-agent-3",
                )
                raise
        svc.touch(run_id)
        return lease.get("instance_id")


def touch(run_id: str) -> None:
    try:
        get_service().touch(run_id)
    except Exception:  # noqa: BLE001
        logger.warning("playground touch failed for run %s", run_id, exc_info=True)


# ------------------------------------------------------------------------ release
def release_run(run_id: str, *, force: bool = False) -> bool:
    try:
        return get_service().release(run_id, force=force)
    except Exception:  # noqa: BLE001
        logger.warning("playground release failed for run %s", run_id, exc_info=True)
        return False


def release_if_run_done(run_id: str | None, sb: Any) -> bool:
    """Release the run's playground once none of its packages can change any more.

    A package still waiting for approval or for a post-fix review keeps the playground alive,
    because rejecting a reviewed fix restores the file on that instance. Abandoned runs are
    handled by the idle timeout in sweep().
    """
    if not run_id or not enabled():
        return False
    try:
        rows = (
            sb.table("remediation_packages")
            .select("status")
            .eq("agent_run_id", run_id)
            .limit(1000)
            .execute()
            .data
            or []
        )
        if any(r.get("status") not in TERMINAL_PACKAGE_STATUSES for r in rows):
            return False
    except Exception:  # noqa: BLE001
        logger.warning("could not check packages of run %s", run_id, exc_info=True)
        return False
    return release_run(run_id)


def release_all(*, force: bool = True) -> int:
    """Release every active playground (the operator's 'get me unstuck' button)."""
    n = 0
    svc = get_service()
    for lease in svc.active_leases():
        try:
            if svc.release(lease["owner_run_id"], force=force):
                n += 1
        except Exception:  # noqa: BLE001
            logger.warning("force release failed for %s", lease.get("id"), exc_info=True)
    return n


def instance_released(instance_id: str) -> bool:
    """True when `instance_id` was an ephemeral playground that has since been released."""
    if not instance_id or not enabled():
        return False
    lease = db.find_by_instance(get_service().sb, instance_id)
    return bool(lease) and lease["status"] in ("released", "failed")


def sweep() -> dict[str, int] | None:
    if not enabled():
        return None
    return get_service().sweep()
