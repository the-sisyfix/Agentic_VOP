"""public.playground_leases access (migration 0045).

Capacity and one-per-run are enforced by two UNIQUE columns, not by read-then-write checks:
`slot_key` ('slot-1'..'slot-N') and `owner_key` (the run id). Both are NULL once a lease is
released, which frees the slot. A claim inserts the first free slot with ON CONFLICT DO NOTHING
(same technique as app/leases.py, so a taken slot is an empty result, not an HTTP 409).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

TABLE = "playground_leases"

# A lease in one of these states holds a slot and an instance.
ACTIVE_STATUSES = ("provisioning", "ready", "releasing")


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def now_iso() -> str:
    return _iso(datetime.now(UTC))


def get_client() -> Any:
    """Service-role client on the `public` schema. Never the dev/demo-scoped client:
    capacity is shared by every pipeline that talks to this Supabase project."""
    from supabase import create_client  # noqa: PLC0415

    from ...config import settings  # noqa: PLC0415

    return create_client(
        settings.agentic_vop_supabase_url, settings.agentic_vop_supabase_service_key
    )


def get_active_for_run(sb: Any, run_id: str) -> dict | None:
    rows = (
        sb.table(TABLE)
        .select("*")
        .eq("owner_run_id", run_id)
        .in_("status", list(ACTIVE_STATUSES))
        .limit(1)
        .execute()
        .data
        or []
    )
    return rows[0] if rows else None


def get_by_id(sb: Any, lease_id: str) -> dict | None:
    rows = sb.table(TABLE).select("*").eq("id", lease_id).limit(1).execute().data or []
    return rows[0] if rows else None


def find_by_instance(sb: Any, instance_id: str) -> dict | None:
    """The most recent lease that owned `instance_id`, in any status."""
    rows = (
        sb.table(TABLE)
        .select("*")
        .eq("instance_id", instance_id)
        .order("created_at", desc=True)
        .limit(1)
        .execute()
        .data
        or []
    )
    return rows[0] if rows else None


def list_active(sb: Any) -> list[dict]:
    return (
        sb.table(TABLE).select("*").in_("status", list(ACTIVE_STATUSES)).limit(500).execute().data
        or []
    )


def try_claim_slot(
    sb: Any,
    *,
    run_id: str,
    max_leases: int,
    fields: dict[str, Any],
) -> dict | None:
    """Insert a `provisioning` row in the first free slot. None means every slot is taken."""
    for n in range(1, max_leases + 1):
        row = {
            **fields,
            "owner_run_id": run_id,
            "owner_key": run_id,
            "slot": n,
            "slot_key": f"slot-{n}",
            "status": "provisioning",
        }
        resp = sb.table(TABLE).upsert(row, on_conflict="slot_key", ignore_duplicates=True).execute()
        if resp.data:
            return resp.data[0]
    return None


def update(sb: Any, lease_id: str, patch: dict[str, Any]) -> dict | None:
    rows = sb.table(TABLE).update(patch).eq("id", lease_id).execute().data or []
    return rows[0] if rows else None


def free_slot(sb: Any, lease_id: str, *, status: str, error: str | None = None) -> None:
    """Move a lease to a terminal status and give its slot and run back."""
    patch: dict[str, Any] = {
        "status": status,
        "owner_key": None,
        "slot_key": None,
        "released_at": now_iso(),
    }
    if error is not None:
        patch["error"] = error[:2000]
    update(sb, lease_id, patch)
