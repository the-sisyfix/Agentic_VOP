"""Playground service: capacity, lifecycle, teardown and sweeping. No AWS, no Supabase."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest

from app.services.playground import persistence as db
from app.services.playground.config import MODE_EPHEMERAL, MODE_STATIC, PlaygroundConfig
from app.services.playground.labs import (
    TargetUnavailable,
    labs_for_scanners,
    resolve_fix_target,
)
from app.services.playground.provider import ProviderError
from app.services.playground.service import (
    CapacityError,
    PlaygroundError,
    PlaygroundService,
    prefix_for_run,
)

# --------------------------------------------------------------------------- fakes


class _Resp:
    def __init__(self, data=None):
        self.data = data or []


class FakeDb:
    """In-memory playground_leases with the two UNIQUE columns the real table has."""

    def __init__(self, clock=None):
        self.rows: list[dict] = []
        self.clock = clock or (lambda: datetime.now(UTC))

    def table(self, name):
        assert name == db.TABLE
        return _Q(self)


class _Q:
    def __init__(self, fdb):
        self.fdb = fdb
        self.op = "select"
        self.filters = []
        self.payload = None
        self.ignore = False
        self.order_by = None

    def select(self, *_a, **_k):
        return self

    def upsert(self, row, on_conflict=None, ignore_duplicates=False):
        self.op, self.payload, self.ignore = "upsert", row, ignore_duplicates
        return self

    def update(self, patch):
        self.op, self.payload = "update", patch
        return self

    def eq(self, col, val):
        self.filters.append(("eq", col, val))
        return self

    def in_(self, col, vals):
        self.filters.append(("in", col, list(vals)))
        return self

    def limit(self, _n):
        return self

    def order(self, col, desc=False):
        self.order_by = (col, desc)
        return self

    def _match(self, row):
        for kind, col, val in self.filters:
            if kind == "eq" and row.get(col) != val:
                return False
            if kind == "in" and row.get(col) not in val:
                return False
        return True

    def execute(self):
        rows = self.fdb.rows
        if self.op == "select":
            out = [dict(r) for r in rows if self._match(r)]
            if self.order_by:
                col, desc = self.order_by
                out.sort(key=lambda r: r.get(col) or "", reverse=desc)
            return _Resp(out)
        if self.op == "update":
            hit = [r for r in rows if self._match(r)]
            for r in hit:
                r.update(self.payload)
            return _Resp([dict(r) for r in hit])
        # upsert ... ON CONFLICT (slot_key) DO NOTHING
        new = self.payload
        if any(r.get("slot_key") and r["slot_key"] == new.get("slot_key") for r in rows):
            return _Resp([])
        if any(r.get("owner_key") and r["owner_key"] == new.get("owner_key") for r in rows):
            raise RuntimeError("duplicate key value violates unique constraint owner_key")
        row = {
            "id": str(uuid.uuid4()),
            "cloud_applied": False,
            "instance_id": None,
            "error": None,
            "ready_at": None,
            "released_at": None,
            "created_at": self.fdb.clock().strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            **new,
        }
        rows.append(row)
        return _Resp([dict(row)])


class FakeProvider:
    def __init__(self):
        self.launched: list[dict] = []
        self.terminated: list[str] = []
        self.scripts: list[tuple[str, str]] = []
        self.fail_launch = False
        self.online_error: Exception | None = None
        self.script_results: list[tuple[str, str, str]] = []  # consumed in order
        self.default_result = ("Success", "PLAYGROUND_OK ACTIVATE_RESULT {} TEARDOWN_RC=0", "")
        self.instances: list[dict] = []
        self._n = 0

    def resolve_ami(self):
        return "ami-0123456789abcdef0"

    def launch(self, **kw):
        if self.fail_launch:
            raise ProviderError("no capacity")
        self._n += 1
        self.launched.append(kw)
        return f"i-{self._n:017d}"

    def wait_online(self, instance_id, timeout_s):
        if self.online_error:
            raise self.online_error

    def run_script(self, instance_id, script, timeout_s):
        self.scripts.append((instance_id, script))
        return self.script_results.pop(0) if self.script_results else self.default_result

    def terminate(self, instance_id):
        self.terminated.append(instance_id)

    def list_playground_instances(self):
        return self.instances


class Clock:
    def __init__(self):
        self.t = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)

    def __call__(self):
        return self.t

    def advance(self, **kw):
        self.t += timedelta(**kw)


def make(max_leases=2, **cfg_kw):
    cfg = PlaygroundConfig(
        mode=MODE_EPHEMERAL,
        instance_profile="p",
        state_bucket="bucket",
        lock_table="locks",
        max_leases=max_leases,
        **cfg_kw,
    )
    clock = Clock()
    fdb, prov = FakeDb(clock), FakeProvider()
    return PlaygroundService(cfg, fdb, prov, now=clock), fdb, prov, clock


# --------------------------------------------------------------------------- tests


def test_prefix_is_deterministic_and_valid_for_activate_sh():
    rid = "7f9c2a10-1b2c-4d5e-8f90-aabbccddeeff"
    assert prefix_for_run(rid) == prefix_for_run(rid) == "pg7f9c2a101b"
    assert prefix_for_run("a") != prefix_for_run("b")
    import re

    assert re.fullmatch(r"[a-z0-9][a-z0-9-]{2,38}[a-z0-9]", prefix_for_run("Run #1!"))


def test_acquire_launches_and_tags_with_the_lease():
    svc, fdb, prov, _ = make()
    lease = svc.acquire("run-1", labs=["appsec"], tenant_id="t1")

    assert lease["status"] == "provisioning" and lease["instance_id"].startswith("i-")
    assert lease["slot_key"] == "slot-1" and lease["owner_key"] == "run-1"
    launch = prov.launched[0]
    assert launch["lease_id"] == lease["id"] and launch["run_id"] == "run-1"
    assert launch["tenant_id"] == "t1" and launch["ami_id"] == "ami-0123456789abcdef0"
    assert launch["name_prefix"] == prefix_for_run("run-1")


def test_acquire_is_idempotent_per_run():
    svc, fdb, prov, _ = make()
    first = svc.acquire("run-1", labs=["appsec"])
    again = svc.acquire("run-1", labs=["appsec"])

    assert again["id"] == first["id"]
    assert len(prov.launched) == 1 and len(fdb.rows) == 1


def test_capacity_is_a_hard_cap_and_a_released_slot_is_reused():
    svc, fdb, prov, _ = make(max_leases=2)
    svc.acquire("run-1", labs=[])
    svc.acquire("run-2", labs=[])

    with pytest.raises(CapacityError):
        svc.acquire("run-3", labs=[])
    assert len(prov.launched) == 2  # nothing was launched for the rejected run

    assert svc.release("run-1") is True
    third = svc.acquire("run-3", labs=[])
    assert third["slot_key"] == "slot-1"


def test_failed_launch_frees_the_slot_and_marks_failed():
    svc, fdb, prov, _ = make(max_leases=1)
    prov.fail_launch = True

    with pytest.raises(PlaygroundError):
        svc.acquire("run-1", labs=[])
    row = fdb.rows[0]
    assert row["status"] == "failed" and row["slot_key"] is None and "no capacity" in row["error"]

    prov.fail_launch = False
    svc.acquire("run-2", labs=[])  # the slot is free again


def test_wait_ready_without_cloud_lab_only_probes():
    svc, fdb, prov, _ = make()
    svc.acquire("run-1", labs=["appsec", "image"])

    lease = svc.wait_ready("run-1")

    assert lease["status"] == "ready" and lease["ready_at"]
    assert len(prov.scripts) == 1  # the probe; no activation
    assert lease["cloud_applied"] is False
    assert svc.instance_for_run("run-1") == lease["instance_id"]


def test_wait_ready_activates_the_cspm_lab_with_the_lease_prefix():
    svc, fdb, prov, _ = make()
    lease = svc.acquire("run-1", labs=["cspm"])

    ready = svc.wait_ready("run-1")

    assert ready["status"] == "ready" and ready["cloud_applied"] is True
    activation = prov.scripts[1][1]
    assert f"--prefix {lease['name_prefix']}" in activation
    assert "--apply" in activation and "--state-bucket bucket" in activation


def test_activation_moves_the_template_out_of_the_scanned_lab_dir():
    svc, fdb, prov, _ = make()
    svc.acquire("run-1", labs=["cspm"])
    svc.wait_ready("run-1")

    activation = prov.scripts[1][1]
    assert (
        "mv /opt/vuln-labs/cspm-lab/main.tf.template /opt/playground/templates/cspm-lab/"
        in activation
    )
    assert activation.index("activate.sh") < activation.index("mv ")  # old images read it first


def test_wait_ready_failure_tears_down_and_frees_the_slot():
    svc, fdb, prov, _ = make(max_leases=1)
    lease = svc.acquire("run-1", labs=["cspm"])
    prov.script_results = [
        ("Success", "PLAYGROUND_OK", ""),
        ("Failed", "", "terraform apply failed"),
    ]

    with pytest.raises(PlaygroundError, match="activation failed"):
        svc.wait_ready("run-1")

    row = fdb.rows[0]
    assert row["status"] == "failed" and row["slot_key"] is None
    assert lease["instance_id"] in prov.terminated
    # partial apply is cleaned up first: probe, activation, then the teardown script
    assert any("terraform destroy" in s for _, s in prov.scripts)
    svc.acquire("run-2", labs=[])


def test_wait_ready_offline_instance_fails_cleanly():
    svc, fdb, prov, _ = make()
    svc.acquire("run-1", labs=["appsec"])
    prov.online_error = ProviderError("did not become SSM Online")

    with pytest.raises(PlaygroundError):
        svc.wait_ready("run-1")
    assert fdb.rows[0]["status"] == "failed" and prov.terminated


def test_wait_ready_requires_state_backend_for_cspm():
    cfg = PlaygroundConfig(mode=MODE_EPHEMERAL, instance_profile="p")
    fdb, prov = FakeDb(), FakeProvider()
    svc = PlaygroundService(cfg, fdb, prov)
    svc.acquire("run-1", labs=["cspm"])

    with pytest.raises(PlaygroundError, match="STATE_BUCKET"):
        svc.wait_ready("run-1")


def test_release_destroys_the_cloud_lab_before_terminating():
    svc, fdb, prov, _ = make()
    lease = svc.acquire("run-1", labs=["cspm"])
    svc.wait_ready("run-1")

    assert svc.release("run-1") is True

    assert "terraform destroy" in prov.scripts[-1][1]
    assert prov.terminated == [lease["instance_id"]]
    row = fdb.rows[0]
    assert row["status"] == "released" and row["slot_key"] is None and row["owner_key"] is None


def test_release_keeps_the_instance_when_teardown_fails():
    svc, fdb, prov, _ = make()
    lease = svc.acquire("run-1", labs=["cspm"])
    svc.wait_ready("run-1")
    prov.script_results = [("Failed", "", "destroy blew up")]

    assert svc.release("run-1") is False

    row = fdb.rows[0]
    assert row["status"] == "releasing" and "teardown failed" in row["error"]
    assert prov.terminated == []  # resources would leak if the instance were terminated now
    assert row["slot_key"] == "slot-1"  # slot stays held until cleanup succeeds
    assert lease["instance_id"]


def test_release_force_terminates_anyway_and_records_the_leak():
    svc, fdb, prov, _ = make()
    svc.acquire("run-1", labs=["cspm"])
    svc.wait_ready("run-1")
    prov.script_results = [("Failed", "", "destroy blew up")]

    assert svc.release("run-1", force=True) is True

    row = fdb.rows[0]
    assert row["status"] == "released" and "cloud resources may remain" in row["error"]
    assert prov.terminated


def test_release_without_a_lease_is_a_noop():
    svc, *_ = make()
    assert svc.release("nobody") is False


def test_sweep_releases_idle_ready_leases_only():
    svc, fdb, prov, clock = make(idle_minutes=30)
    svc.acquire("busy", labs=[])
    svc.acquire("idle", labs=[])
    svc.wait_ready("busy")
    svc.wait_ready("idle")

    clock.advance(minutes=20)
    svc.touch("busy")
    clock.advance(minutes=15)  # idle: 35 min untouched; busy: 15

    counts = svc.sweep()

    assert counts["idle"] == 1
    by_run = {r["owner_run_id"]: r["status"] for r in fdb.rows}
    assert by_run == {"busy": "ready", "idle": "released"}


def test_sweep_releases_expired_leases():
    svc, fdb, prov, clock = make(ttl_minutes=60, idle_minutes=999)
    svc.acquire("run-1", labs=[])
    svc.wait_ready("run-1")

    clock.advance(minutes=61)
    assert svc.sweep()["expired"] == 1
    assert fdb.rows[0]["status"] == "released"


def test_sweep_fails_a_lease_stuck_in_provisioning():
    svc, fdb, prov, clock = make(provision_timeout_minutes=20, idle_minutes=999)
    svc.acquire("run-1", labs=[])

    clock.advance(minutes=21)
    assert svc.sweep()["stuck"] == 1
    assert fdb.rows[0]["status"] == "released" and prov.terminated


def test_sweep_force_terminates_long_expired_leases_whose_teardown_keeps_failing():
    svc, fdb, prov, clock = make(ttl_minutes=60, idle_minutes=999)
    svc.acquire("run-1", labs=["cspm"])
    svc.wait_ready("run-1")
    prov.default_result = ("Failed", "", "destroy blew up")

    clock.advance(minutes=61)
    svc.sweep()
    assert fdb.rows[0]["status"] == "releasing" and not prov.terminated  # first try: keep

    clock.advance(minutes=60)
    svc.sweep()
    assert fdb.rows[0]["status"] == "released" and prov.terminated  # overdue: terminate anyway


def test_sweep_terminates_orphan_instances_but_spares_live_and_young_ones():
    svc, fdb, prov, clock = make()
    lease = svc.acquire("run-1", labs=[])
    old = clock() - timedelta(minutes=45)
    prov.instances = [
        {"instance_id": "i-live", "lease_id": lease["id"], "launched_at": old},
        {"instance_id": "i-orphan", "lease_id": "gone", "launched_at": old},
        {"instance_id": "i-untagged", "lease_id": None, "launched_at": old},
        {
            "instance_id": "i-young",
            "lease_id": "gone",
            "launched_at": clock() - timedelta(minutes=2),
        },
    ]

    assert svc.sweep()["orphans"] == 2
    assert sorted(prov.terminated) == ["i-orphan", "i-untagged"]


def test_labs_for_scanners_matches_the_registry_names():
    labs, unsupported = labs_for_scanners(
        [
            "checkov-ec2",
            "semgrep-ec2",
            "trivy-fs-ec2",
            "trivy-image-java-ec2",
            "serverless-ec2",
            "trivy-os-ec2",
            "trivy-os-al2-ec2",
        ]
    )
    assert labs == ["cspm", "appsec", "image"]
    assert unsupported == ["serverless-ec2"]


def test_resolve_fix_target_rules():
    kw = {"default_instance_id": "i-static"}
    # static mode never changes behavior
    assert (
        resolve_fix_target(
            mode=MODE_STATIC, registry_instance_id=None, lease_instance_id="i-lease", **kw
        )
        == "i-static"
    )
    # a scanner with its own dedicated target keeps it in every mode
    assert (
        resolve_fix_target(
            mode=MODE_EPHEMERAL, registry_instance_id="i-al2", lease_instance_id="i-lease", **kw
        )
        == "i-al2"
    )
    # ephemeral: the run's lease
    assert (
        resolve_fix_target(
            mode=MODE_EPHEMERAL,
            registry_instance_id=None,
            lease_instance_id="i-lease",
            source="semgrep-ec2",
            **kw,
        )
        == "i-lease"
    )
    # host-OS scanners stay on the static instance (separate track)
    assert (
        resolve_fix_target(
            mode=MODE_EPHEMERAL,
            registry_instance_id=None,
            lease_instance_id=None,
            source="trivy-os-ec2",
            **kw,
        )
        == "i-static"
    )
    # ephemeral with no lease is an error, never a silent fallback to the shared instance
    with pytest.raises(TargetUnavailable):
        resolve_fix_target(
            mode=MODE_EPHEMERAL,
            registry_instance_id=None,
            lease_instance_id=None,
            source="semgrep-ec2",
            **kw,
        )
