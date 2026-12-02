"""Per-finding judging for Semgrep-based scanners (semgrep, serverless).

One rule can match several lines in a file, and each match is its own finding.
These tests replay the serverless run where `serverless-hardcoded-secret`
matched lines 20, 21 and 24: every package edited lines 20-21, and the
whole-rule re-scan rolled all three back because line 24 still fired.

The fingerprint step runs the real on-box script (subprocess) against a local
copy of the file, so the hashing the target performs is what is tested.
"""

import json
import shlex
import subprocess
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from app.agents import master_demo
from app.agents.fixer import orchestrator
from app.agents.fixer.config import FixerConfig
from app.agents.fixer.models import BackupResult, FixContext, PreFlightResult, ValidationResult
from app.agents.fixer.strategies import rescan_builder as rb
from app.agents.fixer.strategies.base import BaselineVerdict
from app.agents.fixer.strategies.code_edit_strategy import CodeEditStrategy
from app.agents.fixer.strategies.dependency_strategy import DependencyStrategy
from app.agents.remediation.planner import _extract_iac_context

RULE = "opt.vuln-labs.results.serverless-hardcoded-secret"

PRISTINE = [
    "import os",  # 1
    *[f"# filler {i}" for i in range(2, 20)],  # 2-19
    'AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"',  # 20
    'AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG"',  # 21
    "",  # 22
    "# VULN: Hardcoded API key",  # 23
    'THIRD_PARTY_API_KEY = "sk-live-51JGxf4R"',  # 24
    "def handler(event, context):",  # 25
    "    return 1",  # 26
]
# What SA-3's edit produced: lines 20-21 replaced (and the file grew), 24 untouched.
EDITED = [
    *PRISTINE[:19],
    "AWS_ACCESS_KEY = os.environ.get('AWS_ACCESS_KEY')",
    "AWS_SECRET_KEY = os.environ.get('AWS_SECRET_KEY')",
    "# extra line added by the edit",
    *PRISTINE[21:],
]


def _fp(lines, a, b=None):
    return rb.code_fingerprint(lines[a - 1 : (b or a)])


def _line_of(lines, text):
    return next(i for i, line in enumerate(lines, start=1) if line.startswith(text))


def _semgrep_for(lines):
    """Semgrep JSON for every line the rule's patterns match in `lines`."""
    hits = [
        i
        for i, line in enumerate(lines, start=1)
        if line.split(" =")[0] in ("AWS_ACCESS_KEY", "AWS_SECRET_KEY", "THIRD_PARTY_API_KEY")
        and '= "' in line
    ]
    return json.dumps(
        {
            "results": [{"check_id": RULE, "start": {"line": h}, "end": {"line": h}} for h in hits]
            + [
                {
                    "check_id": "opt.vuln-labs.results.other",
                    "start": {"line": 1},
                    "end": {"line": 1},
                }
            ],
            "errors": [],
        }
    )


class _Box:
    """Fake target: semgrep is simulated, the fingerprint script really runs."""

    def __init__(self, tmp_path, lines, *, fingerprint_ok=True):
        self.path = tmp_path / "lambda_function.py"
        self.fingerprint_ok = fingerprint_ok
        self.calls = []
        self.write(lines)

    def write(self, lines):
        self.lines = list(lines)
        self.path.write_text("\n".join(lines) + "\n")

    def run_command(self, command, **_kw):
        self.calls.append(command)
        if command.startswith("python3 -c"):
            if not self.fingerprint_ok:
                return SimpleNamespace(stdout="", stderr="boom", exit_code=1, duration_ms=1)
            r = subprocess.run(shlex.split(command), capture_output=True, text=True)
            return SimpleNamespace(
                stdout=r.stdout, stderr=r.stderr, exit_code=r.returncode, duration_ms=1
            )
        if command.startswith("grep "):
            return SimpleNamespace(stdout="1\n", stderr="", exit_code=0, duration_ms=1)
        return SimpleNamespace(
            stdout=_semgrep_for(self.lines), stderr="", exit_code=1, duration_ms=1
        )


def _ctx(box, *, fingerprint=None, source="serverless-ec2", vuln=RULE):
    return FixContext(
        fix_run_id=1,
        package_id=1,
        issue_id=1,
        pathway_index=0,
        agent_run_id="run-1",
        package={},
        pathway={"validation_tests": []},
        issue={"source": source, "source_vuln_id": vuln},
        file_path=str(box.path),
        working_directory=str(box.path.parent),
        target_instance_id="i-test",
        finding_fingerprint=fingerprint,
    )


def _strategy(monkeypatch, box, cls=CodeEditStrategy):
    s = cls(config=FixerConfig(), emit_fn=lambda *a, **k: None)
    monkeypatch.setattr(s, "_executor_for", lambda _ctx: box)
    return s


def _judge_after_edit(s, ctx, baseline):
    ctx = ctx.model_copy(update={"rescan_instance": baseline.instance})
    return s.validate(ctx)[0]


# ---------------------------------------------------------------- the reported run
def test_correct_fix_is_kept_when_a_sibling_finding_remains(tmp_path, monkeypatch):
    box = _Box(tmp_path, PRISTINE)
    s = _strategy(monkeypatch, box)
    ctx = _ctx(box, fingerprint=_fp(PRISTINE, 20))
    base = s.baseline_rescan(ctx)
    assert base.state == "present" and base.instance == _fp(PRISTINE, 20)

    box.write(EDITED)
    post = _judge_after_edit(s, ctx, base)
    assert post.passed and post.instance_scoped
    assert "1 other match" in post.comparison_note


def test_fix_that_missed_its_own_line_is_rejected(tmp_path, monkeypatch):
    # The line-24 package edited lines 20-21: its own finding still matches.
    box = _Box(tmp_path, PRISTINE)
    s = _strategy(monkeypatch, box)
    ctx = _ctx(box, fingerprint=_fp(PRISTINE, 24))
    base = s.baseline_rescan(ctx)
    box.write(EDITED)
    post = _judge_after_edit(s, ctx, base)
    assert not post.passed and "still matches" in post.comparison_note


def test_finding_already_fixed_by_a_sibling_is_reported_not_edited(tmp_path, monkeypatch):
    # The file was already edited by the line-20 package (lines shifted). The
    # line-21 finding's code is gone: no change needed, even though the rule
    # still fires on line 24.
    box = _Box(tmp_path, EDITED)
    s = _strategy(monkeypatch, box)
    base = s.baseline_rescan(_ctx(box, fingerprint=_fp(PRISTINE, 21)))
    assert base.state == "absent"
    assert base.result.passed and base.result.instance_scoped
    assert master_demo._is_no_change_run("success", [], [base.result.model_dump()])


def test_survives_line_shift(tmp_path, monkeypatch):
    # After the edit the API key moved from line 24 to 25; the fingerprint
    # still finds it.
    box = _Box(tmp_path, EDITED)
    s = _strategy(monkeypatch, box)
    assert _line_of(EDITED, "THIRD_PARTY_API_KEY") == 25
    base = s.baseline_rescan(_ctx(box, fingerprint=_fp(PRISTINE, 24)))
    assert base.state == "present" and base.instance == _fp(PRISTINE, 24)


# ---------------------------------------------------------------- fallbacks
def test_without_scan_fingerprint_the_whole_rule_is_judged(tmp_path, monkeypatch):
    # Line numbers come from env1 (never fixed); env3 may have shifted, so a
    # reported line can hold a different match. No fingerprint → no pinning.
    box = _Box(tmp_path, PRISTINE)
    s = _strategy(monkeypatch, box)
    ctx = _ctx(box)
    base = s.baseline_rescan(ctx)
    assert base.state == "present" and base.instance is None
    assert not any(c.startswith("python3 -c") for c in box.calls)  # nothing to fingerprint against
    box.write(EDITED)
    post = _judge_after_edit(s, ctx, base)
    assert not post.passed and not post.instance_scoped  # line 24 still fires


def test_any_earlier_change_counts_as_already_remediated(tmp_path, monkeypatch):
    # Not only siblings: if the finding's code is gone for any reason (an
    # earlier run, a developer edit), nothing is edited and it is reported.
    manually_fixed = [
        line.replace('"sk-live-51JGxf4R"', "os.environ['API_KEY']") for line in PRISTINE
    ]
    box = _Box(tmp_path, manually_fixed)
    base = _strategy(monkeypatch, box).baseline_rescan(_ctx(box, fingerprint=_fp(PRISTINE, 24)))
    assert base.state == "absent" and "already changed" in base.result.comparison_note


def test_changed_but_still_vulnerable_code_is_a_new_finding(tmp_path, monkeypatch):
    # The key was swapped for another hardcoded key: the original finding's
    # code is gone (reported remediated); the new match is a separate finding
    # the next scan reports. Nothing still vulnerable is marked fixed for it.
    swapped = [line.replace("sk-live-51JGxf4R", "sk-live-OTHERKEY") for line in PRISTINE]
    box = _Box(tmp_path, swapped)
    base = _strategy(monkeypatch, box).baseline_rescan(_ctx(box, fingerprint=_fp(PRISTINE, 24)))
    assert base.state == "absent"
    assert "3 other match" in base.result.comparison_note


def test_fingerprint_failure_after_edit_fails_closed(tmp_path, monkeypatch):
    box = _Box(tmp_path, PRISTINE)
    s = _strategy(monkeypatch, box)
    ctx = _ctx(box, fingerprint=_fp(PRISTINE, 20))
    base = s.baseline_rescan(ctx)
    box.write(EDITED)
    box.fingerprint_ok = False
    post = _judge_after_edit(s, ctx, base)
    assert not post.passed and "could not fingerprint" in post.comparison_note


def test_fingerprint_failure_at_baseline_judges_whole_rule(tmp_path, monkeypatch):
    box = _Box(tmp_path, PRISTINE, fingerprint_ok=False)
    base = _strategy(monkeypatch, box).baseline_rescan(_ctx(box, fingerprint=_fp(PRISTINE, 20)))
    assert base.state == "present" and base.instance is None


def test_rule_fully_gone_still_passes_without_fingerprinting(tmp_path, monkeypatch):
    box = _Box(tmp_path, PRISTINE)
    s = _strategy(monkeypatch, box)
    ctx = _ctx(box, fingerprint=_fp(PRISTINE, 20))
    base = s.baseline_rescan(ctx)
    box.write([line for line in PRISTINE if '= "' not in line])
    calls_before = len(box.calls)
    post = _judge_after_edit(s, ctx, base)
    assert post.passed and not post.instance_scoped
    assert not any(c.startswith("python3 -c") for c in box.calls[calls_before:])


def test_no_source_code_reaches_the_trace(tmp_path, monkeypatch):
    # The fingerprint command prints hashes only, never the matched code.
    box = _Box(tmp_path, PRISTINE)
    _strategy(monkeypatch, box).baseline_rescan(_ctx(box, fingerprint=_fp(PRISTINE, 20)))
    cmd = next(c for c in box.calls if c.startswith("python3 -c"))
    out = subprocess.run(shlex.split(cmd), capture_output=True, text=True).stdout
    assert "AKIA" not in out and "sk-live" not in out


# ---------------------------------------------------------------- other scanners untouched
def test_trivy_fs_never_fingerprints(tmp_path, monkeypatch):
    calls = []

    class _Ex:
        def run_command(self, command, **_kw):
            calls.append(command)
            body = "VOP_TRIVY_FS_BEGIN\nCVE-1\tpkg\trequirements.txt\nVOP_TRIVY_FS_END\n"
            return SimpleNamespace(stdout=body, stderr="", exit_code=0, duration_ms=1)

    box = _Box(tmp_path, PRISTINE)
    s = DependencyStrategy(config=FixerConfig(), emit_fn=lambda *a, **k: None)
    monkeypatch.setattr(s, "_executor_for", lambda _ctx: _Ex())
    base = s.baseline_rescan(_ctx(box, source="trivy-fs-ec2", vuln="CVE-1"))
    assert base.state == "present" and base.instance is None
    assert not any(c.startswith("python3 -c") for c in calls)


@pytest.mark.parametrize(
    ("source", "supported"),
    [
        ("semgrep-ec2", True),
        ("serverless-ec2", True),
        ("trivy-fs-ec2", False),
        ("trivy-image-ec2", False),
        ("checkov-ec2", False),
        ("trivy-os-ec2", False),
    ],
)
def test_only_semgrep_family_is_judged_per_finding(source, supported):
    assert rb.supports_fingerprints(source) is supported


# ---------------------------------------------------------------- wiring
def test_orchestrator_carries_the_pinned_finding_to_the_after_scan(monkeypatch):
    seen = {}

    class _S:
        def pre_flight_check(self, ctx):
            return PreFlightResult(ready=True, checks=[])

        def baseline_rescan(self, ctx):
            res = ValidationResult(
                test_name="b",
                method="cli",
                command="",
                expected="",
                actual="",
                passed=False,
                is_rescan=True,
            )
            return BaselineVerdict("present", "n", res, instance="f" * 64)

        def backup(self, ctx):
            return BackupResult(
                backup_reference="", backup_type="none", created_at=datetime.now(UTC)
            )

        def execute(self, ctx):
            return []

        def validate(self, ctx):
            seen["instance"] = ctx.rescan_instance
            return []

        def rollback(self, ctx):
            return []

    monkeypatch.setattr(orchestrator, "check_run_health", lambda *a, **k: None)
    monkeypatch.setattr(orchestrator, "set_status", lambda *a, **k: None)
    monkeypatch.setattr(orchestrator, "run_preflight_rewrite", lambda ctx, emit: (ctx.pathway, []))
    ctx = FixContext(
        fix_run_id=1,
        package_id=1,
        issue_id=1,
        pathway_index=0,
        agent_run_id="r",
        package={},
        pathway={},
        issue={},
        target_instance_id="i",
    )
    orchestrator._run_lifecycle(
        None,
        1,
        _S(),
        ctx,
        emit_fn=lambda *a, **k: None,
        started_at=datetime.now(UTC),
        timeout_seconds=60,
    )
    assert seen["instance"] == "f" * 64


def test_scan_fingerprint_is_read_from_the_raw_finding():
    assert orchestrator._scan_fingerprint({"code_fingerprint": "a" * 64}) == "a" * 64
    assert orchestrator._scan_fingerprint({"code_fingerprint": "short"}) is None
    assert orchestrator._scan_fingerprint(None) is None


def test_planner_reads_scan_server_line_shape():
    raw = {"rule_id": RULE, "path": "/x/lambda_function.py", "start_line": 24, "end_line": 24}
    assert _extract_iac_context({}, raw)["file_line_range"] == [24, 24]
    assert _extract_iac_context({}, {"file_line_range": [1, 5]})["file_line_range"] == [1, 5]


def test_instance_pass_credits_only_the_package_finding():
    rs = {
        "is_rescan": True,
        "passed": True,
        "phase": "post_fix",
        "judged_id": RULE,
        "instance_scoped": True,
    }
    fixed, unaddressed = master_demo._credit_findings(
        [rs], [10, 11], {10: RULE, 11: RULE}, primary_issue_id=10
    )
    assert fixed == [10] and unaddressed == [11]


# ---------------------------------------------------------------- SA-3 targeting
from app.agents.remediation.agent_v2 import _target_lines_note  # noqa: E402


def test_sa3_is_told_which_line_this_finding_is():
    note = _target_lines_note(
        "serverless-ec2", {"file_line_range": [24, 24], "file_path": "/x/lambda.py"}
    )
    assert "line 24" in note and "separate findings" in note
    assert "lines 3-5" in _target_lines_note("semgrep-ec2", {"file_line_range": [3, 5]})


@pytest.mark.parametrize(
    "source", ["trivy-fs-ec2", "checkov-ec2", "trivy-image-ec2", "trivy-os-ec2"]
)
def test_sa3_targeting_note_only_for_semgrep_family(source):
    assert _target_lines_note(source, {"file_line_range": [24, 24]}) is None


def test_sa3_targeting_note_needs_a_valid_range():
    assert _target_lines_note("serverless-ec2", {}) is None
    assert _target_lines_note("serverless-ec2", {"file_line_range": ["24", 24]}) is None
