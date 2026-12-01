"""PlaygroundService: one short-lived playground per pipeline run.

    acquire(run_id, labs)   claim a slot (hard cap), launch the instance. Fast (seconds).
    wait_ready(run_id)      wait for SSM, probe the image, activate the labs. About a minute.
    release(run_id)         tear the lab resources down, terminate the instance, free the slot.
    sweep()                 expire stale leases and terminate orphaned instances.

All state is in public.playground_leases, so any process or API worker sees the same capacity.
Callers pick the moment: acquire at trigger so boot overlaps ingest and planning, wait_ready
before the fix stage, release when the run's fixes are done.
"""

from __future__ import annotations

import hashlib
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from . import persistence as db
from .config import PlaygroundConfig
from .provider import ProviderError, TargetProvider

logger = logging.getLogger(__name__)

# A released lease's instance may legitimately still be shutting down. Only instances older than
# this with no active lease count as orphans.
ORPHAN_GRACE_MINUTES = 15
# After a lease passes its hard expiry we keep trying a clean teardown for this long, then
# terminate anyway (and say so in the lease's error field) so instances never run forever.
FORCE_AFTER_EXPIRY_MINUTES = 60

PROBE_SCRIPT = """
for i in $(seq 1 18); do systemctl is-active --quiet docker && break; sleep 5; done
test -f /opt/playground/MANIFEST.json && test -x /opt/playground/activate.sh \
  && systemctl is-active --quiet docker && echo PLAYGROUND_OK
"""


class CapacityError(RuntimeError):
    """Every playground slot is in use."""


class PlaygroundError(RuntimeError):
    """A playground could not be created, prepared or found."""


def prefix_for_run(run_id: str) -> str:
    """Deterministic, unique-per-run name prefix used in every real AWS resource name.

    Lowercase letters and digits only, 12 characters, so it satisfies activate.sh's rules and
    keeps S3 bucket names ("cspm-lab-<prefix>-bucket") well under 63 characters.
    """
    cleaned = re.sub(r"[^a-z0-9]", "", (run_id or "").lower())
    if len(cleaned) < 10:
        cleaned = hashlib.sha256((run_id or "x").encode()).hexdigest()
    return "pg" + cleaned[:10]


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _teardown_script(state_bucket: str, lock_table: str) -> str:
    return f"""set -u
cd /opt/vuln-labs/cspm-lab || {{ echo "TEARDOWN_SKIP no cspm lab dir"; exit 0; }}
[ -f backend.hcl ] || {{ echo "TEARDOWN_SKIP lab was never activated"; exit 0; }}
KEY=$(awk -F'"' '/^key/ {{print $2}}' backend.hcl)
terraform destroy -auto-approve -input=false -no-color
RC=$?
if [ $RC -eq 0 ] && [ -n "$KEY" ]; then
  aws s3 rm "s3://{state_bucket}/$KEY" || true
  aws dynamodb delete-item --table-name "{lock_table}" \
    --key "{{\\"LockID\\":{{\\"S\\":\\"{state_bucket}/$KEY-md5\\"}}}}" || true
fi
echo TEARDOWN_RC=$RC
exit $RC
"""


class PlaygroundService:
    def __init__(
        self, cfg: PlaygroundConfig, sb: Any, provider: TargetProvider, now: Any = None
    ) -> None:
        self.cfg = cfg
        self.sb = sb
        self.provider = provider
        self._now = now or (lambda: datetime.now(UTC))

    # ------------------------------------------------------------------ acquire
    def acquire(self, run_id: str, *, labs: list[str], tenant_id: str | None = None) -> dict:
        """Claim a slot and launch the instance. Idempotent per run."""
        existing = db.get_active_for_run(self.sb, run_id)
        if existing:
            return existing

        ami_id = self.provider.resolve_ami()
        now = self._now()
        try:
            lease = db.try_claim_slot(
                self.sb,
                run_id=run_id,
                max_leases=self.cfg.max_leases,
                fields={
                    "tenant_id": tenant_id,
                    "ami_id": ami_id,
                    "name_prefix": prefix_for_run(run_id),
                    "labs": ",".join(labs),
                    "cloud_applied": False,
                    "last_used_at": _iso(now),
                    "expires_at": _iso(now + timedelta(minutes=self.cfg.ttl_minutes)),
                },
            )
        except Exception:
            # Two workers claimed for the same run at once: the owner_key unique constraint
            # rejected the second. Use the first one's lease.
            existing = db.get_active_for_run(self.sb, run_id)
            if existing:
                return existing
            raise
        if lease is None:
            raise CapacityError(
                f"all {self.cfg.max_leases} playground slots are in use; try again shortly"
            )
        try:
            instance_id = self.provider.launch(
                lease_id=lease["id"],
                run_id=run_id,
                tenant_id=tenant_id,
                ami_id=ami_id,
                name_prefix=lease["name_prefix"],
                expires_at=lease["expires_at"],
            )
        except Exception as e:
            db.free_slot(self.sb, lease["id"], status="failed", error=f"launch failed: {e}")
            raise PlaygroundError(f"could not launch playground for run {run_id}: {e}") from e
        updated = db.update(self.sb, lease["id"], {"instance_id": instance_id})
        return updated or {**lease, "instance_id": instance_id}

    # --------------------------------------------------------------- wait_ready
    def wait_ready(self, run_id: str, *, timeout_s: int | None = None) -> dict:
        lease = db.get_active_for_run(self.sb, run_id)
        if lease is None:
            raise PlaygroundError(f"run {run_id} has no active playground")
        if lease["status"] == "ready":
            return lease
        if lease["status"] != "provisioning" or not lease.get("instance_id"):
            raise PlaygroundError(f"playground {lease['id']} is {lease['status']}, cannot wait")

        timeout_s = timeout_s or self.cfg.provision_timeout_minutes * 60
        instance_id = lease["instance_id"]
        try:
            self.provider.wait_online(instance_id, timeout_s)
            status, out, err = self.provider.run_script(instance_id, PROBE_SCRIPT, 150)
            if status != "Success" or "PLAYGROUND_OK" not in out:
                raise PlaygroundError(f"image probe failed ({status}): {(err or out)[-300:]}")

            if "cspm" in (lease.get("labs") or "").split(","):
                self._activate_cloud_lab(lease)
        except Exception as e:
            # Another worker may have finished preparing this same lease while we failed
            # (for example on the Terraform state lock). Then there is nothing to abandon.
            current = db.get_by_id(self.sb, lease["id"])
            if current and current["status"] == "ready":
                return current
            self._abandon(lease, f"not ready: {e}")
            if isinstance(e, PlaygroundError):
                raise
            raise PlaygroundError(f"playground for run {run_id} did not become ready: {e}") from e

        now = self._now()
        updated = db.update(
            self.sb,
            lease["id"],
            {"status": "ready", "ready_at": _iso(now), "last_used_at": _iso(now)},
        )
        return updated or {**lease, "status": "ready"}

    def _activate_cloud_lab(self, lease: dict) -> None:
        if not (self.cfg.state_bucket and self.cfg.lock_table):
            raise PlaygroundError(
                "PLAYGROUND_STATE_BUCKET and PLAYGROUND_LOCK_TABLE are required for the cspm lab"
            )
        # Mark first: if apply fails halfway, some resources may exist and teardown must run.
        db.update(self.sb, lease["id"], {"cloud_applied": True})
        cmd = (
            f"/opt/playground/activate.sh --prefix {lease['name_prefix']} --labs cspm "
            f"--state-bucket {self.cfg.state_bucket} --lock-table {self.cfg.lock_table} "
            f"--region {self.cfg.region} --apply"
            # Older images keep main.tf.template inside the lab directory, where it makes checkov
            # also run its CloudFormation scanner (its JSON output becomes a list). Move it out
            # after activation so the lab directory matches the scan source. No-op on newer images.
            " && if [ -f /opt/vuln-labs/cspm-lab/main.tf.template ]; then"
            " mkdir -p /opt/playground/templates/cspm-lab"
            " && mv /opt/vuln-labs/cspm-lab/main.tf.template /opt/playground/templates/cspm-lab/;"
            " fi"
        )
        status, out, err = self.provider.run_script(lease["instance_id"], cmd, 600)
        if status != "Success" or "ACTIVATE_RESULT" not in out:
            raise PlaygroundError(f"lab activation failed ({status}): {(err or out)[-300:]}")

    def _abandon(self, lease: dict, reason: str) -> None:
        """A playground that never became ready: tear it down and free the slot as `failed`."""
        fresh = db.get_by_id(self.sb, lease["id"]) or lease
        self._teardown_and_terminate(fresh, force=True, final_status="failed", reason=reason)

    # ------------------------------------------------------------------ release
    def release(self, run_id: str, *, force: bool = False) -> bool:
        """Tear down and free the playground. False means nothing was released: there was no
        lease, or the cloud teardown failed and `force` was off (the lease stays `releasing`
        so a later sweep retries)."""
        lease = db.get_active_for_run(self.sb, run_id)
        if lease is None:
            return False
        return self._release_lease(lease, force=force)

    def _release_lease(self, lease: dict, *, force: bool) -> bool:
        db.update(self.sb, lease["id"], {"status": "releasing"})
        return self._teardown_and_terminate(lease, force=force, final_status="released")

    def _teardown_and_terminate(
        self, lease: dict, *, force: bool, final_status: str, reason: str | None = None
    ) -> bool:
        instance_id = lease.get("instance_id")
        notes: list[str] = [reason] if reason else []

        if lease.get("cloud_applied") and instance_id:
            ok, detail = self._destroy_cloud_lab(instance_id)
            if not ok:
                if not force:
                    db.update(self.sb, lease["id"], {"error": f"teardown failed: {detail}"[:2000]})
                    return False
                notes.append(
                    f"teardown failed, terminated anyway, cloud resources may remain "
                    f"(prefix {lease.get('name_prefix')}): {detail}"
                )

        if instance_id:
            try:
                self.provider.terminate(instance_id)
            except ProviderError as e:
                db.update(self.sb, lease["id"], {"error": f"terminate failed: {e}"[:2000]})
                return False

        db.free_slot(self.sb, lease["id"], status=final_status, error="; ".join(notes) or None)
        return True

    def _destroy_cloud_lab(self, instance_id: str) -> tuple[bool, str]:
        try:
            status, out, err = self.provider.run_script(
                instance_id, _teardown_script(self.cfg.state_bucket, self.cfg.lock_table), 600
            )
        except Exception as e:  # noqa: BLE001 — unreachable instance etc.
            return False, f"{type(e).__name__}: {e}"
        if status == "Success":
            return True, ""
        return False, f"{status}: {(err or out)[-300:]}"

    # -------------------------------------------------------------------- misc
    def touch(self, run_id: str) -> None:
        """Mark the playground as in use, so the idle timer restarts."""
        lease = db.get_active_for_run(self.sb, run_id)
        if lease:
            db.update(self.sb, lease["id"], {"last_used_at": _iso(self._now())})

    def get_lease(self, run_id: str) -> dict | None:
        return db.get_active_for_run(self.sb, run_id)

    def active_count(self) -> int:
        return len(db.list_active(self.sb))

    def active_leases(self) -> list[dict]:
        return db.list_active(self.sb)

    def instance_for_run(self, run_id: str) -> str | None:
        lease = db.get_active_for_run(self.sb, run_id)
        if lease and lease["status"] == "ready":
            return lease.get("instance_id")
        return None

    # -------------------------------------------------------------------- sweep
    def sweep(self) -> dict[str, int]:
        """Release expired, idle and stuck leases; terminate instances no lease owns."""
        now = self._now()
        counts = {"expired": 0, "idle": 0, "stuck": 0, "orphans": 0, "retry_pending": 0}
        active = db.list_active(self.sb)

        for lease in active:
            expires = _parse(lease.get("expires_at"))
            last_used = _parse(lease.get("last_used_at")) or _parse(lease.get("created_at"))
            created = _parse(lease.get("created_at"))
            kind = None
            if expires and now >= expires:
                kind = "expired"
            elif (
                lease["status"] == "ready"
                and last_used
                and now - last_used >= timedelta(minutes=self.cfg.idle_minutes)
            ):
                kind = "idle"
            elif (
                lease["status"] == "provisioning"
                and created
                and now - created >= timedelta(minutes=self.cfg.provision_timeout_minutes)
            ):
                kind = "stuck"
            elif lease["status"] == "releasing":
                kind = "retry_pending"
            if kind is None:
                continue

            overdue = bool(
                expires and now - expires >= timedelta(minutes=FORCE_AFTER_EXPIRY_MINUTES)
            )
            if self._release_lease(lease, force=overdue):
                counts[kind] += 1

        live_lease_ids = {lease["id"] for lease in db.list_active(self.sb)}
        for inst in self.provider.list_playground_instances():
            age = now - inst["launched_at"]
            if inst.get("lease_id") in live_lease_ids:
                continue
            if age < timedelta(minutes=ORPHAN_GRACE_MINUTES):
                continue
            try:
                self.provider.terminate(inst["instance_id"])
                counts["orphans"] += 1
            except ProviderError:
                logger.warning("could not terminate orphan %s", inst["instance_id"], exc_info=True)
        return counts
