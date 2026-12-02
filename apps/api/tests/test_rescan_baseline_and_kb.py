"""Before/after judging and KB provenance for SA-4's authoritative re-scan.

Covers:
  * the pre-edit baseline (present / absent / error) and the rule-file check
    that keeps "0 matches" from meaning "the scanner wasn't looking";
  * the orchestrator acting on the baseline: an already-remediated finding is
    reported without editing or rolling back, and an unjudgeable one is not
    edited at all;
  * KB recipes: captured only when the current judge proved the fix, and
    replayed / retrieved only if stamped with the current judge version.
"""

import json
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from app.agents.fixer import orchestrator
from app.agents.fixer.config import FixerConfig
from app.agents.fixer.models import (
    BackupResult,
    FixContext,
    PreFlightResult,
    StrategyOutcome,
    ValidationResult,
)
from app.agents.fixer.strategies import rescan_builder as rb
from app.agents.fixer.strategies.base import BaselineVerdict
from app.agents.fixer.strategies.code_edit_strategy import CodeEditStrategy
from app.agents.fixer.strategies.dependency_strategy import DependencyStrategy
from app.agents.fixer.strategies.iac_strategy import IaCStrategy
from app.agents.remediation import kb_capture, kb_replay, kb_retrieval

AUTH = "/opt/vuln-labs/appsec-lab/auth.py"
MAIN_TF = "/opt/vuln-labs/serverless-lab/main.tf"
REQS = "/opt/vuln-labs/appsec-lab/requirements.txt"
RULE = "opt.vuln-labs.results.hardcoded-secret-key"
CVE = "CVE-2023-30861"


def _semgrep(*check_ids):
    return json.dumps({"results": [{"check_id": c} for c in check_ids], "errors": []})


def _trivy(*cves):
    """Compact trivy-fs report (template format the builder requests)."""
    body = "".join(f"\n{c}\tpkg\trequirements.txt" for c in cves)
    return "VOP_TRIVY_FS_BEGIN" + body + "\nVOP_TRIVY_FS_END\n"


class _Executor:
    """Answers each command by its scanner: semgrep, trivy, or the rule-file grep."""

    def __init__(self, *, scan=("", "", 0), rules=("1\n", "", 0)):
        self.scan, self.rules, self.calls = scan, rules, []

    def run_command(self, command, **_kw):
        self.calls.append(command)
        out, err, code = self.rules if command.startswith("grep ") else self.scan
        return SimpleNamespace(stdout=out, stderr=err, exit_code=code, duration_ms=1)


def _ctx(source, vuln_id, file_path, tests=()):
    return FixContext(
        fix_run_id=1,
        package_id=1,
        issue_id=1,
        pathway_index=0,
        agent_run_id="run-1",
        package={},
        pathway={"validation_tests": list(tests)},
        issue={"source": source, "source_vuln_id": vuln_id},
        file_path=file_path,
        working_directory="/opt/vuln-labs",
        target_instance_id="i-test",
    )


def _strategy(cls, monkeypatch, executor):
    s = cls(config=FixerConfig(), emit_fn=lambda *a, **k: None)
    monkeypatch.setattr(s, "_executor_for", lambda _ctx: executor)
    return s


# ---------------------------------------------------------------- rule-file check
def test_rule_presence_check_uses_the_slug_and_the_real_rule_file():
    plan = rb.build_rule_presence_check(source="semgrep-ec2", source_vuln_id=RULE)
    assert plan.command.startswith("grep -cE ")
    assert "hardcoded-secret-key" in plan.command
    assert "opt.vuln-labs" not in plan.command
    assert plan.command.endswith("/opt/vuln-labs/results/semgrep-rules.yaml")
    serverless = rb.build_rule_presence_check(source="serverless-ec2", source_vuln_id="x-y")
    assert serverless.command.endswith("/opt/vuln-labs/results/serverless-rules.yaml")


@pytest.mark.parametrize(
    ("out", "code", "passed"),
    [("1\n", 0, True), ("2\n", 0, True), ("0\n", 1, False), ("", 2, False), ("oops", 0, False)],
)
def test_rule_presence_parser_is_fail_closed(out, code, passed):
    plan = rb.build_rule_presence_check(source="semgrep-ec2", source_vuln_id=RULE)
    assert plan.parser(out, "", code).passed is passed


def test_rule_presence_refuses_ids_that_are_not_plain_identifiers():
    with pytest.raises(rb.BuilderError):
        rb.build_rule_presence_check(source="semgrep-ec2", source_vuln_id="a.b'; rm -rf /")


def test_trivy_has_no_rule_file_check():
    assert rb.build_rule_presence_check(source="trivy-fs-ec2", source_vuln_id=CVE) is None


# ---------------------------------------------------------------- baseline states
def test_baseline_present_when_rule_still_fires(monkeypatch):
    ex = _Executor(scan=(_semgrep(RULE), "", 1))
    v = _strategy(CodeEditStrategy, monkeypatch, ex).baseline_rescan(
        _ctx("semgrep-ec2", RULE, AUTH)
    )
    assert v.state == "present"
    assert not any(c.startswith("grep ") for c in ex.calls)  # rule check only needed for "absent"


def test_baseline_absent_when_rule_loaded_and_not_firing(monkeypatch):
    ex = _Executor(scan=(_semgrep("opt.vuln-labs.results.weak-hash-md5"), "", 1))
    v = _strategy(CodeEditStrategy, monkeypatch, ex).baseline_rescan(
        _ctx("semgrep-ec2", RULE, AUTH)
    )
    assert v.state == "absent"
    assert v.result.judge == rb.JUDGE_TAG


def test_baseline_error_when_rule_not_in_rule_file(monkeypatch):
    # The scanner cannot see a rule it never loaded: "0 matches" proves nothing.
    ex = _Executor(scan=(_semgrep(), "", 0), rules=("0\n", "", 1))
    v = _strategy(CodeEditStrategy, monkeypatch, ex).baseline_rescan(
        _ctx("semgrep-ec2", RULE, AUTH)
    )
    assert v.state == "error"


@pytest.mark.parametrize("scan", [("", "boom", 2), ("", "", 0), ("0\n", "", 0)])
def test_baseline_error_when_scanner_gives_no_verdict(monkeypatch, scan):
    ex = _Executor(scan=scan)
    v = _strategy(CodeEditStrategy, monkeypatch, ex).baseline_rescan(
        _ctx("semgrep-ec2", RULE, AUTH)
    )
    assert v.state == "error"


def test_baseline_for_trivy_fs(monkeypatch):
    present = _strategy(DependencyStrategy, monkeypatch, _Executor(scan=(_trivy(CVE), "", 0)))
    assert present.baseline_rescan(_ctx("trivy-fs-ec2", CVE, REQS)).state == "present"
    absent = _strategy(DependencyStrategy, monkeypatch, _Executor(scan=(_trivy("CVE-1"), "", 0)))
    assert absent.baseline_rescan(_ctx("trivy-fs-ec2", CVE, REQS)).state == "absent"
    crashed = _strategy(DependencyStrategy, monkeypatch, _Executor(scan=("", "FATAL", 1)))
    assert crashed.baseline_rescan(_ctx("trivy-fs-ec2", CVE, REQS)).state == "error"


def test_baseline_for_serverless_tf_through_iac(monkeypatch):
    ex = _Executor(scan=(_semgrep("opt.vuln-labs.results.tf-hardcoded-db-password"), "", 1))
    s = _strategy(IaCStrategy, monkeypatch, ex)
    v = s.baseline_rescan(
        _ctx("serverless-ec2", "opt.vuln-labs.results.tf-hardcoded-db-password", MAIN_TF)
    )
    assert v.state == "present"
    assert "serverless-rules.yaml" in ex.calls[0]


def test_no_baseline_for_scanners_not_judged_by_the_builder(monkeypatch):
    ex = _Executor()
    s = _strategy(IaCStrategy, monkeypatch, ex)
    assert s.baseline_rescan(_ctx("checkov-ec2", "CKV_AWS_24", "/x/main.tf")) is None
    assert ex.calls == []


def test_iac_validate_uses_authoritative_rescan_for_serverless_tf(monkeypatch):
    sa3 = {
        "name": "rescan",
        "method": "cli",
        "command": "semgrep --config /wrong.yaml main.tf | grep -c x || true",
        "expected": "0",
    }
    ex = _Executor(scan=(_semgrep(), "", 0))
    s = _strategy(IaCStrategy, monkeypatch, ex)
    results = s.validate(_ctx("serverless-ec2", "opt.vuln-labs.results.tf-x", MAIN_TF, [sa3]))
    rescans = [r for r in results if r.is_rescan]
    assert len(rescans) == 1 and rescans[0].passed and rescans[0].judge == rb.JUDGE_TAG
    assert all("/wrong.yaml" not in c for c in ex.calls)


# ---------------------------------------------------------------- orchestrator
class _Strategy:
    """Records which phases ran; the baseline verdict is injected."""

    def __init__(self, baseline):
        self._baseline, self.ran = baseline, []

    def pre_flight_check(self, ctx):
        self.ran.append("preflight")
        return PreFlightResult(ready=True, checks=[])

    def baseline_rescan(self, ctx):
        self.ran.append("baseline")
        return self._baseline

    def backup(self, ctx):
        self.ran.append("backup")
        return BackupResult(backup_reference="", backup_type="none", created_at=datetime.now(UTC))

    def execute(self, ctx):
        self.ran.append("execute")
        return []

    def validate(self, ctx):
        self.ran.append("validate")
        return []

    def rollback(self, ctx):
        self.ran.append("rollback")
        return []


def _verdict(state):
    res = ValidationResult(
        test_name="Baseline re-scan (before edit)",
        method="cli",
        command="semgrep ...",
        expected="",
        actual="",
        passed=state == "absent",
        is_rescan=True,
        judge=rb.JUDGE_TAG,
    )
    return BaselineVerdict(state, f"{state} note", res)


def _lifecycle(monkeypatch, strategy):
    monkeypatch.setattr(orchestrator, "check_run_health", lambda *a, **k: None)
    monkeypatch.setattr(orchestrator, "set_status", lambda *a, **k: None)
    rewriter_calls = []
    monkeypatch.setattr(
        orchestrator,
        "run_preflight_rewrite",
        lambda ctx, emit: rewriter_calls.append(1) or (ctx.pathway, []),
    )
    events = []
    outcome = orchestrator._run_lifecycle(
        None,
        1,
        strategy,
        _ctx("semgrep-ec2", RULE, AUTH),
        emit_fn=lambda *a, **k: events.append(a),
        started_at=datetime.now(UTC),
        timeout_seconds=600,
    )
    return outcome, rewriter_calls, events


def test_already_remediated_reports_success_without_touching_anything(monkeypatch):
    strat = _Strategy(_verdict("absent"))
    outcome, rewriter_calls, _ = _lifecycle(monkeypatch, strat)
    assert outcome.status == "success" and outcome.no_change_required
    assert strat.ran == ["preflight", "baseline"]
    assert rewriter_calls == []  # no LLM spend on a finding that is already gone
    assert outcome.rollback_results == []


def test_unjudgeable_finding_is_not_edited(monkeypatch):
    strat = _Strategy(_verdict("error"))
    outcome, _, _ = _lifecycle(monkeypatch, strat)
    assert outcome.status == "failed" and not outcome.no_change_required
    assert "backup" not in strat.ran and "execute" not in strat.ran
    assert "unchanged" in outcome.error_message


def test_present_finding_proceeds_to_the_fix(monkeypatch):
    strat = _Strategy(_verdict("present"))
    _lifecycle(monkeypatch, strat)
    assert strat.ran[:4] == ["preflight", "baseline", "backup", "execute"]


# ---------------------------------------------------------------- KB capture
class _KB:
    """Minimal supabase stand-in recording inserts, updates and filters."""

    def __init__(self, existing=None):
        self.existing, self.inserted, self.updated, self.filters = existing or [], [], [], []

    def table(self, _name):
        return _Q(self)


class _Q:
    def __init__(self, kb):
        self.kb, self.op, self.payload = kb, "select", None

    def select(self, cols):
        self.kb.filters.append(("select", cols))
        return self

    def insert(self, row):
        self.op, self.payload = "insert", row
        return self

    def update(self, row):
        self.op, self.payload = "update", row
        return self

    def eq(self, col, val):
        self.kb.filters.append(("eq", col, val))
        return self

    def gte(self, col, val):
        self.kb.filters.append(("gte", col, val))
        return self

    def order(self, *a, **k):
        return self

    def limit(self, _n):
        return self

    def execute(self):
        if self.op == "insert":
            self.kb.inserted.append(self.payload)
            return SimpleNamespace(data=[{"id": 99}])
        if self.op == "update":
            self.kb.updated.append(self.payload)
            return SimpleNamespace(data=[])
        return SimpleNamespace(data=self.kb.existing)


def _outcome(*, judge, passed=True, no_change=False):
    return StrategyOutcome(
        status="success",
        validation_results=[
            ValidationResult(
                test_name="rescan",
                method="cli",
                command="semgrep ...",
                expected="",
                actual="",
                passed=passed,
                is_rescan=True,
                judge=judge,
            )
        ],
        no_change_required=no_change,
    )


def _capture_ctx(source="semgrep-ec2"):
    c = _ctx(source, RULE, AUTH)
    return c.model_copy(
        update={"pathway": {"remediation_steps": [{"step": "edit"}], "validation_tests": []}}
    )


def test_capture_stamps_the_judge_version():
    kb = _KB()
    assert kb_capture.capture_successful_fix(kb, _capture_ctx(), _outcome(judge=rb.JUDGE_TAG)) == 99
    assert kb.inserted[0]["judge_version"] == rb.JUDGE_VERSION


@pytest.mark.parametrize("judge", [None, "rescan_builder/v1"])
def test_capture_refuses_a_fix_the_current_judge_did_not_prove(judge):
    kb = _KB()
    assert kb_capture.capture_successful_fix(kb, _capture_ctx(), _outcome(judge=judge)) is None
    assert kb.inserted == []


def test_capture_refuses_a_no_change_outcome():
    kb = _KB()
    out = _outcome(judge=rb.JUDGE_TAG, no_change=True)
    assert kb_capture.capture_successful_fix(kb, _capture_ctx(), out) is None


def test_capture_replaces_a_legacy_recipe_with_the_reproven_one():
    kb = _KB(existing=[{"id": 7, "confidence_score": 95, "judge_version": None}])
    out = _outcome(judge=rb.JUDGE_TAG)
    assert kb_capture.capture_successful_fix(kb, _capture_ctx(), out, confidence_score=60) == 7
    assert kb.updated and kb.updated[0]["judge_version"] == rb.JUDGE_VERSION


def test_capture_for_unjudged_scanner_does_not_touch_judge_version():
    kb = _KB()
    ctx = _capture_ctx(source="checkov-ec2")
    assert kb_capture.capture_successful_fix(kb, ctx, _outcome(judge=None)) == 99
    assert "judge_version" not in kb.inserted[0]
    assert ("select", "id, confidence_score") in kb.filters


# ---------------------------------------------------------------- KB reuse filters
@pytest.mark.parametrize(
    ("source", "filtered"),
    [
        ("semgrep-ec2", True),
        ("serverless-ec2", True),
        ("trivy-fs-ec2", True),
        ("checkov-ec2", False),
        (None, False),
    ],
)
def test_retrieval_only_uses_current_judge_recipes_for_judged_scanners(source, filtered):
    kb = _KB()
    kb_retrieval.retrieve_examples(kb, check_id=RULE, family="injection", source=source)
    has = ("gte", "judge_version", rb.JUDGE_VERSION) in kb.filters
    assert has is filtered


@pytest.mark.parametrize(("min_judge", "filtered"), [(rb.JUDGE_VERSION, True), (None, False)])
def test_replay_candidate_filter(min_judge, filtered):
    kb = _KB()
    kb_replay._find_replay_candidate(kb, RULE, None, min_judge_version=min_judge)
    assert (("gte", "judge_version", rb.JUDGE_VERSION) in kb.filters) is filtered


# ---------------------------------------------------------------- demo reporting
from app.agents import master_demo  # noqa: E402


def _rs(**kw):
    return {
        "is_rescan": True,
        "passed": True,
        "command": "semgrep scan --json x.py",
        "expected": "",
        **kw,
    }


def test_rescan_results_carry_the_judged_id_and_phase(monkeypatch):
    ex = _Executor(scan=(_semgrep(RULE), "", 1))
    s = _strategy(CodeEditStrategy, monkeypatch, ex)
    base = s.baseline_rescan(_ctx("semgrep-ec2", RULE, AUTH)).result
    assert (base.judged_id, base.phase) == (RULE, "baseline")
    post = s.validate(_ctx("semgrep-ec2", RULE, AUTH))[0]
    assert (post.judged_id, post.phase) == (RULE, "post_fix")


def test_authoritative_rescan_credits_the_finding_it_judged():
    # The new re-scan command has no `grep -c '<rule>'`, so text parsing alone
    # credited nothing ("0 fixed, 3 unaddressed"). The structured id does.
    fixed, unaddressed = master_demo._credit_findings(
        [_rs(judged_id=RULE, phase="post_fix")], [1, 2], {1: RULE, 2: "weak-hash-md5"}
    )
    assert fixed == [1] and unaddressed == [2]


def test_sibling_with_the_same_rule_is_credited_namespace_tolerant():
    fixed, _ = master_demo._credit_findings(
        [_rs(judged_id=RULE, phase="post_fix")], [1, 2], {1: RULE, 2: "hardcoded-secret-key"}
    )
    assert fixed == [1, 2]


def test_baseline_result_never_credits_a_fix():
    fixed, unaddressed = master_demo._credit_findings(
        [_rs(judged_id=RULE, phase="baseline")], [1], {1: RULE}
    )
    assert fixed == [] and unaddressed == [1]


def test_legacy_grep_shaped_rescan_still_credited():
    legacy = _rs(command=f"semgrep --config r.yaml x.py | grep -c '{RULE}' || true", expected="0")
    fixed, _ = master_demo._credit_findings([legacy], [1], {1: RULE})
    assert fixed == [1]


def test_no_change_run_detection():
    baseline_pass = [{"is_rescan": True, "passed": True, "phase": "baseline"}]
    assert master_demo._is_no_change_run("success", [], baseline_pass)
    assert not master_demo._is_no_change_run("success", [{"status": "success"}], baseline_pass)
    assert not master_demo._is_no_change_run("failed", [], baseline_pass)
    assert not master_demo._is_no_change_run("success", [], [{"is_rescan": True, "passed": True}])
