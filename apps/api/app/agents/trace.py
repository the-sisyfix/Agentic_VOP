import logging
import os
from typing import Any

from ..db import supabase_admin

# =============================================================================
# File logger — mirrors trace events to a local log file
# =============================================================================
_LOG_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "logs")
os.makedirs(_LOG_DIR, exist_ok=True)

_trace_logger = logging.getLogger("agent_trace")
_trace_logger.setLevel(logging.DEBUG)
_trace_logger.propagate = False  # Don't send to root logger / terminal

# File handler — append mode, never deletes old traces
_log_file = os.path.join(_LOG_DIR, "agent_trace.log")
_file_handler = logging.FileHandler(_log_file, mode="a", encoding="utf-8")
_file_handler.setFormatter(
    logging.Formatter("%(asctime)s | %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
)
_trace_logger.addHandler(_file_handler)


def emit_trace(
    run_id: str,
    agent: str,  # "master" | "sub-agent-1" | "sub-agent-2" | "system"
    event_type: str,  # "DISPATCH" | "MESSAGE" | "DONE" | "ERROR"
    message: str,
    payload: dict[str, Any] | None = None,
) -> None:
    """Insert one row into agent_trace_events. Realtime pushes it to subscribed clients."""
    # Log to file + console. The short run id lets concurrent runs be told
    # apart: `grep '\[5fb8bfa4\]' logs/agent_trace.log` gives one run's steps.
    _trace_logger.info(f"[{(run_id or '-')[:8]}] [{agent}] [{event_type}] {message}")

    # Write to DB (for UI)
    sb = supabase_admin()
    sb.table("agent_trace_events").insert(
        {
            "run_id": run_id,
            "agent": agent,
            "event_type": event_type,
            "message": message,
            "payload": payload,
        }
    ).execute()


def is_cancellation_requested(run_id: str) -> bool:
    """Check whether this run should abort. Two signals — either means "stop":

      - `cancellation_requested = true` (operator hit Stop)
      - `status != 'running'` (row force-closed externally — treat as abort
        so an operator-triggered DB fixup actually stops master's package loop)

    Polled at checkpoints by Master + Sub-Agents to exit early. DB errors
    return False (fail-open) so a transient hiccup doesn't kill a run.
    """
    if not run_id:
        return False
    try:
        sb = supabase_admin()
        row = (
            sb.table("agent_runs")
            .select("cancellation_requested, status")
            .eq("run_id", run_id)
            .single()
            .execute()
            .data
        )
        if not row:
            return False
        if row.get("cancellation_requested"):
            return True
        status = (row.get("status") or "").lower()
        return status not in ("", "running", "queued")
    except Exception:  # noqa: BLE001 — DB hiccup shouldn't kill the run
        return False


class RunCancelledError(Exception):
    """Raised by agents when they detect a cancellation request and want
    to bail out of the current run cleanly."""
