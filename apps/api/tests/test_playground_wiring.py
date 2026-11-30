"""How the pipelines use the playground: target resolution, queueing, release, trigger checks."""

import pytest
from fastapi import HTTPException

from app import main
from app.agents.fixer import orchestrator
from app.agents.fixer.config import FixerConfig
from app.services.playground import runtime
from app.services.playground.config import MODE_EPHEMERAL, MODE_STATIC, PlaygroundConfig
from app.services.playground.labs import translate_prefix
from app.services.playground.service import CapacityError, PlaygroundError, PlaygroundService
from tests.test_playground_service import Clock, FakeDb, FakeProvider


class FakeRunsDb:
    """Stands in for the pipeline's own client: agent_runs.targets and remediation_packages."""

    def __init__(self, scanners=None, package_statuses=()):
        self.scanners = scanners
        self.statuses = list(package_statuses)

    def table(self, name):
        owner = self

        class Q:
            def select(self, *_a, **_k):
                return self

            def eq(self, *_a, **_k):
                return self

            def limit(self, *_a, **_k):
                return self

            def execute(self):
                class R:
                    data = []

                if name == "agent_runs":
                    R.data = [{"targets": {"scanners": owner.scanners}}] if owner.scanners else []
                if name == "remediation_packages":
                    R.data = [{"status": s} for s in owner.statuses]
                return R

        return Q()


@pytest.fixture
def pg(monkeypatch):
    cfg = PlaygroundConfig(
        mode=MODE_EPHEMERAL, instance_profile="p", state_bucket="b", lock_table="l", max_leases=2
    )
    clock = Clock()
    fdb, prov = FakeDb(clock), FakeProvider()
    svc = PlaygroundService(cfg, fdb, prov, now=clock)
    monkeypatch.setattr(runtime, "get_service", lambda: svc)
    monkeypatch.setattr(runtime, "config", lambda: cfg)
    return svc, fdb, prov


def _emit_sink():
    seen = []
    return seen, lambda run_id, agent, kind, msg, *a, **k: seen.append(msg)


# ------------------------------------------------------------------ ensure_ready
def test_ensure_ready_creates_waits_and_returns_a_ready_lease(pg):
    svc, fdb, prov = pg
    seen, emit = _emit_sink()

    lease = runtime.ensure_ready(
        run_id="run-1", sb=FakeRunsDb(["semgrep-ec2"]), fallback_scanners=[], emit_fn=emit
    )

    assert lease["status"] == "ready" and lease["labs"] == "appsec"
    assert any("Preparing" in m for m in seen) and any("ready" in m for m in seen)


def test_ensure_ready_reuses_the_runs_lease(pg):
    svc, fdb, prov = pg
    _, emit = _emit_sink()
    first = runtime.ensure_ready(
        run_id="r", sb=FakeRunsDb(["semgrep-ec2"]), fallback_scanners=[], emit_fn=emit
    )
    again = runtime.ensure_ready(
        run_id="r", sb=FakeRunsDb(["semgrep-ec2"]), fallback_scanners=[], emit_fn=emit
    )

    assert again["id"] == first["id"] and len(prov.launched) == 1


def test_ensure_ready_uses_the_package_source_when_the_run_has_no_targets(pg):
    svc, *_ = pg
    _, emit = _emit_sink()

    lease = runtime.ensure_ready(
        run_id="fix-uuid", sb=FakeRunsDb(None), fallback_scanners=["checkov-ec2"], emit_fn=emit
    )

    assert lease["labs"] == "cspm" and lease["cloud_applied"] is True


def test_ensure_ready_queues_when_full_then_proceeds_when_a_slot_frees(pg):
    svc, fdb, prov = pg
    svc.acquire("busy-1", labs=[])
    svc.acquire("busy-2", labs=[])
    seen, emit = _emit_sink()
    polls = []

    def sleep(_s):
        polls.append(1)
        if len(polls) == 2:
            svc.release("busy-1")  # somebody finishes while we wait

    lease = runtime.ensure_ready(
        run_id="waiting",
        sb=FakeRunsDb(["semgrep-ec2"]),
        fallback_scanners=[],
        emit_fn=emit,
        poll_s=0,
        sleep=sleep,
    )

    assert lease["status"] == "ready" and len(polls) == 2
    assert sum("queued" in m for m in seen) == 1  # told the user once, not on every poll


def test_ensure_ready_gives_up_after_the_queue_limit(pg):
    svc, *_ = pg
    svc.acquire("busy-1", labs=[])
    svc.acquire("busy-2", labs=[])
    _, emit = _emit_sink()

    with pytest.raises(CapacityError):
        runtime.ensure_ready(
            run_id="waiting",
            sb=FakeRunsDb(["semgrep-ec2"]),
            fallback_scanners=[],
            emit_fn=emit,
            wait_max_s=20,
            poll_s=10,
            sleep=lambda _s: None,
        )


def test_ensure_ready_refuses_unsupported_scanners(pg):
    _, emit = _emit_sink()
    with pytest.raises(PlaygroundError, match="serverless"):
        runtime.ensure_ready(
            run_id="r", sb=FakeRunsDb(["serverless-ec2"]), fallback_scanners=[], emit_fn=emit
        )


# ----------------------------------------------------------------- trigger checks
def test_trigger_refuses_unsupported_scanners_with_400(pg):
    with pytest.raises(runtime.TriggerRejected) as e:
        runtime.check_trigger(["semgrep-ec2", "serverless-ec2"], needs_capacity=True)
    assert e.value.status_code == 400


def test_trigger_refuses_when_full_but_only_for_runs_that_need_a_slot_now(pg):
    svc, *_ = pg
    svc.acquire("a", labs=[])
    svc.acquire("b", labs=[])

    with pytest.raises(runtime.TriggerRejected) as e:
        runtime.check_trigger(["semgrep-ec2"], needs_capacity=True)
    assert e.value.status_code == 409
    runtime.check_trigger(["semgrep-ec2"], needs_capacity=False)  # HITL: takes its slot at approve


def test_main_trigger_helper_maps_rejections_to_http_errors(pg, monkeypatch):
    with pytest.raises(HTTPException) as e:
        main._playground_check_trigger(["serverless-ec2"], needs_capacity=True)
    assert e.value.status_code == 400

    monkeypatch.setattr(runtime, "config", lambda: PlaygroundConfig(mode=MODE_STATIC))
    main._playground_check_trigger(["serverless-ec2"], needs_capacity=True)  # static: untouched


# ------------------------------------------------------------------------ release
def test_release_waits_for_every_package_to_finish(pg):
    svc, fdb, prov = pg
    svc.acquire("run-1", labs=[])
    svc.wait_ready("run-1")

    assert (
        runtime.release_if_run_done(
            "run-1", FakeRunsDb(package_statuses=["fixed", "awaiting_review"])
        )
        is False
    )
    assert (
        runtime.release_if_run_done(
            "run-1", FakeRunsDb(package_statuses=["fixed", "ready_for_execution"])
        )
        is False
    )
    assert fdb.rows[0]["status"] == "ready"

    assert (
        runtime.release_if_run_done(
            "run-1", FakeRunsDb(package_statuses=["fixed", "review_rejected", "rejected"])
        )
        is True
    )
    assert fdb.rows[0]["status"] == "released"


def test_release_when_a_run_produced_no_packages(pg):
    svc, fdb, _ = pg
    svc.acquire("run-1", labs=[])
    assert runtime.release_if_run_done("run-1", FakeRunsDb(package_statuses=[])) is True


def test_release_if_done_does_nothing_in_static_mode(pg, monkeypatch):
    svc, fdb, _ = pg
    svc.acquire("run-1", labs=[])
    monkeypatch.setattr(runtime, "config", lambda: PlaygroundConfig(mode=MODE_STATIC))
    assert runtime.release_if_run_done("run-1", FakeRunsDb(package_statuses=[])) is False
    assert fdb.rows[0]["status"] == "provisioning"


def test_release_all_frees_every_playground(pg):
    svc, fdb, _ = pg
    svc.acquire("a", labs=[])
    svc.acquire("b", labs=[])
    assert runtime.release_all() == 2
    assert {r["status"] for r in fdb.rows} == {"released"}


def test_instance_released_tells_gone_from_alive(pg):
    svc, fdb, _ = pg
    lease = svc.acquire("run-1", labs=[])
    assert runtime.instance_released(lease["instance_id"]) is False
    svc.release("run-1")
    assert runtime.instance_released(lease["instance_id"]) is True
    assert runtime.instance_released("i-never-seen") is False
    assert main._playground_gone(lease["instance_id"]) is True


def test_wrapped_pipeline_begins_and_releases_even_when_the_body_fails(pg, monkeypatch):
    svc, fdb, _ = pg
    monkeypatch.setattr(main, "supabase_admin_demo", lambda: FakeRunsDb(package_statuses=[]))

    def body():
        assert (
            fdb.rows and fdb.rows[0]["status"] == "provisioning"
        )  # booted before the pipeline ran
        raise RuntimeError("ingestion blew up")

    with pytest.raises(RuntimeError):
        main._playground_wrapped("run-1", ["semgrep-ec2"], body)()

    assert fdb.rows[0]["status"] == "released"


def test_single_fix_endpoint_releases_its_playground_after_the_fix(pg):
    svc, fdb, _ = pg
    svc.acquire("fix-uuid", labs=[])
    ran = []

    main._playground_release_after("fix-uuid", lambda: ran.append(1))()

    assert ran == [1] and fdb.rows[0]["status"] == "released"


# ------------------------------------------------------------ planning (SA-3 reads)
def test_planning_uses_the_runs_playground_after_it_is_ready(pg):
    svc, fdb, prov = pg
    svc.acquire("run-1", labs=["appsec"])
    seen, emit = _emit_sink()

    instance = runtime.planning_instance("run-1", emit)

    assert instance == fdb.rows[0]["instance_id"] and fdb.rows[0]["status"] == "ready"
    assert any("plan against" in m for m in seen)


def test_planning_without_a_playground_keeps_the_static_baseline_and_creates_nothing(pg):
    svc, fdb, prov = pg
    assert runtime.planning_instance("hitl-run", None) is None
    assert fdb.rows == [] and prov.launched == []


def test_planning_is_a_noop_in_static_mode(pg, monkeypatch):
    svc, *_ = pg
    svc.acquire("run-1", labs=[])
    monkeypatch.setattr(runtime, "config", lambda: PlaygroundConfig(mode=MODE_STATIC))
    assert runtime.planning_instance("run-1", None) is None


def test_planning_reports_a_playground_that_never_gets_ready(pg):
    svc, fdb, prov = pg
    svc.acquire("run-1", labs=["appsec"])
    prov.script_results = [("Failed", "", "probe failed")]
    seen, emit = _emit_sink()

    with pytest.raises(PlaygroundError):
        runtime.planning_instance("run-1", emit)
    assert any("not ready for planning" in m for m in seen)


def test_fetch_file_reads_from_the_playground_instance(pg, monkeypatch):
    from app.agents.remediation.tools import file_fetch
    from app.agents.remediation.tools.budget import AgentBudget

    svc, fdb, _ = pg
    svc.acquire("run-1", labs=["appsec"])
    sent = {}

    class Ssm:
        def send_command(self, InstanceIds, **_k):  # noqa: N803
            sent["instance"] = InstanceIds[0]
            raise RuntimeError("stop here")

    monkeypatch.setattr(file_fetch.boto3, "client", lambda *a, **k: Ssm())
    with pytest.raises(RuntimeError, match="stop here"):
        file_fetch.fetch_file(
            "/opt/vuln-labs/appsec-lab/auth.py",
            AgentBudget(max_calls=3, max_cost_usd=1),
            run_id="run-1",
            emit_fn=lambda *a, **k: None,
        )
    assert sent["instance"] == fdb.rows[0]["instance_id"]


# ----------------------------------------------------------------- target resolution
def _patch_source(monkeypatch, source, registry=None):
    monkeypatch.setattr(orchestrator, "_source_for_package", lambda sb, pid: source)
    monkeypatch.setattr(orchestrator, "_registry_target_instance", lambda s: registry)


CFG = FixerConfig(env2_instance_id="i-static")


def test_target_is_the_static_instance_when_the_mode_is_static(monkeypatch):
    monkeypatch.setattr(runtime, "config", lambda: PlaygroundConfig(mode=MODE_STATIC))
    _patch_source(monkeypatch, "semgrep-ec2")

    assert orchestrator._resolve_fix_target(None, 1, CFG, "run", lambda *a, **k: None) == (
        "i-static",
        None,
    )


def test_target_is_the_scanners_dedicated_instance_in_both_modes(monkeypatch):
    monkeypatch.setattr(runtime, "config", lambda: PlaygroundConfig(mode=MODE_STATIC))
    _patch_source(monkeypatch, "trivy-os-al2-ec2", registry="i-al2")
    assert orchestrator._resolve_fix_target(None, 1, CFG, "run", None) == ("i-al2", None)

    monkeypatch.setattr(runtime, "config", lambda: PlaygroundConfig(mode=MODE_EPHEMERAL))
    monkeypatch.setattr(
        runtime, "ensure_ready", lambda **k: pytest.fail("must not create a playground")
    )
    assert orchestrator._resolve_fix_target(None, 1, CFG, "run", None) == ("i-al2", None)


def test_host_os_scanners_without_a_dedicated_target_stay_on_the_static_instance(monkeypatch):
    monkeypatch.setattr(runtime, "config", lambda: PlaygroundConfig(mode=MODE_EPHEMERAL))
    monkeypatch.setattr(
        runtime, "ensure_ready", lambda **k: pytest.fail("must not create a playground")
    )
    _patch_source(monkeypatch, "trivy-os-ec2")

    assert orchestrator._resolve_fix_target(None, 1, CFG, "run", None) == ("i-static", None)


def test_ephemeral_target_is_the_runs_playground_and_carries_its_prefix(monkeypatch):
    monkeypatch.setattr(runtime, "config", lambda: PlaygroundConfig(mode=MODE_EPHEMERAL))
    _patch_source(monkeypatch, "checkov-ec2")
    seen = {}

    def fake_ensure(**kw):
        seen.update(kw)
        return {"instance_id": "i-lease", "name_prefix": "pgabc123def4"}

    monkeypatch.setattr(runtime, "ensure_ready", fake_ensure)

    target = orchestrator._resolve_fix_target(None, 1, CFG, "run-9", lambda *a, **k: None)

    assert target == ("i-lease", "pgabc123def4")
    assert seen["run_id"] == "run-9" and seen["fallback_scanners"] == ["checkov-ec2"]


# --------------------------------------------------------------- prefix translation
def test_translate_prefix_rewrites_nested_steps_without_touching_the_original():
    pathway = {
        "remediation_steps": [{"step": "sed -i s/x/y/ cspm-lab-vop-vuln-lab-env3-bucket"}],
        "validation_tests": [
            {
                "command": "aws s3api get-bucket-versioning --bucket cspm-lab-vop-vuln-lab-env3-bucket"
            }
        ],
        "confidence": 91,
    }

    out = translate_prefix(pathway, "vop-vuln-lab-env3", "pg1a2b3c4d5e")

    assert "cspm-lab-pg1a2b3c4d5e-bucket" in out["remediation_steps"][0]["step"]
    assert "cspm-lab-pg1a2b3c4d5e-bucket" in out["validation_tests"][0]["command"]
    assert out["confidence"] == 91
    assert "vop-vuln-lab-env3" in pathway["remediation_steps"][0]["step"]  # input untouched
    assert (
        translate_prefix(pathway, "", "x") is pathway
        and translate_prefix(pathway, "a", "a") is pathway
    )
