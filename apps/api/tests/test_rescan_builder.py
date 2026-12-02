"""Fail-closed behaviour of SA-4's authoritative re-scan.

Every case here is a way the old judge returned a silent PASS. The invariant
under test: a re-scan passes only when the scanner ran cleanly, produced a
well-formed report, and the specific rule / CVE is absent from the target.
"""

import json
from types import SimpleNamespace

import pytest

from app.agents.fixer.config import FixerConfig
from app.agents.fixer.models import FixContext
from app.agents.fixer.orchestrator import _MUTATING_COMMAND_RE
from app.agents.fixer.strategies import rescan_builder as rb
from app.agents.fixer.strategies.code_edit_strategy import CodeEditStrategy

APPSEC_FILE = "/opt/vuln-labs/appsec-lab/auth.py"
SERVERLESS_FILE = "/opt/vuln-labs/serverless-lab/lambda_function.py"
MANIFEST = "/opt/vuln-labs/appsec-lab/requirements.txt"
CVE = "CVE-2023-30861"


def _semgrep(results=(), errors=(), skipped=()):
    return json.dumps(
        {"results": list(results), "errors": list(errors), "paths": {"skipped": list(skipped)}}
    )


def _trivy(vuln_ids=()):
    vulns = [{"VulnerabilityID": v} for v in vuln_ids]
    return json.dumps(
        {"SchemaVersion": 2, "Results": [{"Target": "requirements.txt", "Vulnerabilities": vulns}]}
    )


def _trivy_fs(*ids, end=True):
    """The compact report `trivy fs --format template` renders for the builder."""
    body = "".join(f"\n{i}\tpkg\trequirements.txt" for i in ids)
    return "VOP_TRIVY_FS_BEGIN" + body + ("\nVOP_TRIVY_FS_END\n" if end else "\n")


def _trivy_image(*ids, end=True, targets=1):
    """The CVE-filtered report `trivy image --format template` renders for the builder.

    Only MATCH lines for the judged CVE are rendered, so callers pass just the
    ids that are the judged one; TARGET lines prove a target was analysed.
    """
    body = "".join(f"\nTARGET\t{len(ids) + 5}\timg (debian 10.13)" for _ in range(targets))
    body += "".join(f"\nMATCH\tpkg{n}\t1.0\t1.1\timg (debian 10.13)" for n, _ in enumerate(ids))
    return "VOP_TRIVY_IMAGE_BEGIN" + body + ("\nVOP_TRIVY_IMAGE_END\n" if end else "\n")


def _report(source, ids=()):
    """Each trivy builder's compact template report; trivy-image renders only the judged CVE."""
    if source.startswith("trivy-fs"):
        return _trivy_fs(*ids)
    return _trivy_image(*[i for i in ids if i == CVE])


def _plan(source, vuln_id, file_path):
    return rb.build(source=source, source_vuln_id=vuln_id, file_path=file_path)


# ---------------------------------------------------------------- semgrep / serverless
SEMGREP_CASES = [
    ("semgrep-ec2", "weak-hash-md5", APPSEC_FILE, "semgrep-rules.yaml"),
    ("serverless-ec2", "lambda-hardcoded-secret", SERVERLESS_FILE, "serverless-rules.yaml"),
]


@pytest.mark.parametrize(("source", "rule", "path", "rules_file"), SEMGREP_CASES)
class TestSemgrepFamily:
    def test_command_uses_real_rule_file_and_no_masking(self, source, rule, path, rules_file):
        cmd = _plan(source, rule, path).command
        assert f"/opt/vuln-labs/results/{rules_file}" in cmd
        assert path in cmd
        assert "|| true" not in cmd and "| grep" not in cmd

    def test_clean_report_passes(self, source, rule, path, rules_file):
        v = _plan(source, rule, path).parser(_semgrep(), "", 0)
        assert v.passed and v.count == 0

    def test_other_rules_firing_does_not_block_a_fix(self, source, rule, path, rules_file):
        out = _semgrep(results=[{"check_id": "weak-hash-sha1"}])
        assert _plan(source, rule, path).parser(out, "", 1).passed

    def test_rule_still_firing_fails(self, source, rule, path, rules_file):
        out = _semgrep(results=[{"check_id": rule}])
        v = _plan(source, rule, path).parser(out, "", 1)
        assert not v.passed and v.count == 1

    def test_namespaced_check_id_still_matches(self, source, rule, path, rules_file):
        out = _semgrep(results=[{"check_id": f"opt.vuln-labs.results.x.{rule}"}])
        assert not _plan(source, rule, path).parser(out, "", 1).passed

    def test_namespaced_finding_id_against_short_result_still_matches(
        self, source, rule, path, rules_file
    ):
        out = _semgrep(results=[{"check_id": rule}])
        assert not _plan(source, f"opt.vuln-labs.results.x.{rule}", path).parser(out, "", 1).passed

    @pytest.mark.parametrize("exit_code", [2, 3, 7, 137])
    def test_scanner_crash_fails(self, source, rule, path, rules_file, exit_code):
        v = _plan(source, rule, path).parser("", "boom", exit_code)
        assert not v.passed and v.scanner_error

    @pytest.mark.parametrize("stdout", ["", "   \n", "0\n", "0", "null", "[]", "not json"])
    def test_non_report_output_fails(self, source, rule, path, rules_file, stdout):
        # "0" is what the old `grep -c ... || true` pipeline printed.
        for exit_code in (0, 1):
            assert not _plan(source, rule, path).parser(stdout, "", exit_code).passed

    def test_json_object_without_results_list_fails(self, source, rule, path, rules_file):
        assert not _plan(source, rule, path).parser("{}", "", 0).passed

    def test_missing_rule_file_error_fails_even_on_exit_0(self, source, rule, path, rules_file):
        out = _semgrep(errors=[{"message": "unable to find a config", "level": "error"}])
        v = _plan(source, rule, path).parser(out, "", 0)
        assert not v.passed and v.scanner_error

    def test_parse_error_on_target_fails(self, source, rule, path, rules_file):
        # Semgrep drops a file it cannot parse; that must not read as "0 findings".
        out = _semgrep(errors=[{"message": "Syntax error", "level": "warn", "path": path}])
        assert not _plan(source, rule, path).parser(out, "", 0).passed

    def test_target_skipped_fails(self, source, rule, path, rules_file):
        out = _semgrep(skipped=[{"path": path, "reason": "too_big"}])
        assert not _plan(source, rule, path).parser(out, "", 0).passed

    def test_unrelated_warning_does_not_fail(self, source, rule, path, rules_file):
        out = _semgrep(errors=[{"message": "skipped", "level": "warn", "path": "/other/file.py"}])
        assert _plan(source, rule, path).parser(out, "", 0).passed


# ---------------------------------------------------------------- trivy fs / image
TRIVY_CASES = [
    ("trivy-fs-ec2", MANIFEST),
    ("trivy-image-ec2", None),
    ("trivy-image-java-ec2", None),
    ("trivy-image-python-ec2", None),
]


@pytest.mark.parametrize(("source", "path"), TRIVY_CASES)
class TestTrivy:
    def test_command_has_no_masking(self, source, path):
        cmd = _plan(source, CVE, path).command
        assert cmd.startswith("trivy ") and "|| true" not in cmd and "| grep" not in cmd

    def test_cve_gone_passes(self, source, path):
        v = _plan(source, CVE, path).parser(_report(source, ["CVE-2000-0001"]), "", 0)
        assert v.passed and v.count == 0

    def test_cve_present_fails(self, source, path):
        v = _plan(source, CVE, path).parser(_report(source, [CVE, "CVE-2000-0001"]), "", 0)
        assert not v.passed and v.count == 1

    @pytest.mark.parametrize("exit_code", [1, 2, 124])
    def test_nonzero_exit_fails_even_with_clean_looking_output(self, source, path, exit_code):
        assert not _plan(source, CVE, path).parser(_report(source), "", exit_code).passed

    @pytest.mark.parametrize("stdout", ["", "  ", "{}", "[]", "0", "garbage"])
    def test_non_report_output_fails(self, source, path, stdout):
        assert not _plan(source, CVE, path).parser(stdout, "", 0).passed

    def test_report_without_schema_version_fails(self, source, path):
        assert not _plan(source, CVE, path).parser(json.dumps({"Results": []}), "", 0).passed


IMAGE_SOURCES = ["trivy-image-ec2", "trivy-image-java-ec2", "trivy-image-python-ec2"]


@pytest.mark.parametrize("source", IMAGE_SOURCES)
class TestTrivyImageReport:
    def test_judges_the_local_daemon_image_only(self, source):
        cmd = _plan(source, CVE, None).command
        assert "--image-src docker" in cmd and "--format template" in cmd
        assert "--format json" not in cmd

    def test_truncated_report_fails(self, source):
        v = _plan(source, CVE, None).parser(_trivy_image(end=False), "", 0)
        assert not v.passed and v.scanner_error

    def test_no_analysed_target_fails(self, source):
        # An image trivy could not analyse has no vulnerabilities to miss.
        v = _plan(source, CVE, None).parser(_trivy_image(targets=0), "", 0)
        assert not v.passed and v.scanner_error

    def test_malformed_line_fails(self, source):
        out = "VOP_TRIVY_IMAGE_BEGIN\nTARGET\tx\timg\nVOP_TRIVY_IMAGE_END\n"
        assert not _plan(source, CVE, None).parser(out, "", 0).passed

    def test_every_package_still_carrying_the_cve_counts(self, source):
        v = _plan(source, CVE, None).parser(_trivy_image(CVE, CVE, CVE), "", 0)
        assert not v.passed and v.count == 3

    @pytest.mark.parametrize("bad", ['CVE-1" }}{{ evil', "CVE 1", "$(id)", "'x'"])
    def test_unsafe_vuln_id_refused(self, source, bad):
        with pytest.raises(rb.BuilderError):
            _plan(source, bad, None)

    def test_debian_temp_ids_accepted(self, source):
        assert _plan(source, "TEMP-0841856-B18BAF", None).command


def test_trivy_fs_scans_the_edited_manifests_directory():
    assert _plan("trivy-fs-ec2", CVE, MANIFEST).command.endswith("/opt/vuln-labs/appsec-lab")


# ---------------------------------------------------------------- builder contract
@pytest.mark.parametrize(
    ("source", "supported"),
    [
        ("semgrep-ec2", True),
        ("serverless-ec2", True),
        ("trivy-fs-ec2", True),
        ("trivy-image-ec2", True),
        ("trivy-image-java-ec2", True),
        ("trivy-image-python-ec2", True),
        ("checkov-ec2", False),
        ("trivy-os-ec2", False),
        ("trivy-os-al2-ec2", False),
        ("", False),
    ],
)
def test_is_supported(source, supported):
    assert rb.is_supported(source) is supported


@pytest.mark.parametrize(
    "kwargs",
    [
        {"source": "semgrep-ec2", "source_vuln_id": "", "file_path": APPSEC_FILE},
        {"source": "semgrep-ec2", "source_vuln_id": "r", "file_path": None},
        {"source": "serverless-ec2", "source_vuln_id": "r", "file_path": ""},
        {"source": "checkov-ec2", "source_vuln_id": "CKV_AWS_24", "file_path": "main.tf"},
    ],
)
def test_builder_refuses_what_it_cannot_judge(kwargs):
    with pytest.raises(rb.BuilderError):
        rb.build(**kwargs)


# ---------------------------------------------------------------- no-edit-no-fix guard
@pytest.mark.parametrize(
    "command",
    [
        "sed -i 's/md5/sha256/' /opt/x/auth.py",
        "sed -n -i.bak 's/a/b/' f",
        "terraform apply -auto-approve",
        "docker build -t img .",
        "docker tag a b",
        "apt-get install -y openssl",
        "apt-get -y upgrade",
        "yum update -y openssl",
        "pip install flask==3.0.0",
        "npm install lodash@4.17.21",
    ],
)
def test_mutating_commands_are_recognised(command):
    assert _MUTATING_COMMAND_RE.search(command)


@pytest.mark.parametrize(
    "command",
    [
        "cat /opt/x/auth.py",
        "grep -n md5 /opt/x/auth.py",
        "python3 -m py_compile /opt/x/auth.py",
        "semgrep scan --config rules.yaml auth.py",
        "trivy fs --format json /opt/x",
        "ls -la",
        "pip list",
        "echo 'verify the edit landed and apply'",
    ],
)
def test_read_only_commands_do_not_count_as_edits(command):
    assert not _MUTATING_COMMAND_RE.search(command)


# ---------------------------------------------------------------- strategy wiring
class _FakeExecutor:
    def __init__(self, stdout="", stderr="", exit_code=0):
        self.calls = []
        self._r = SimpleNamespace(stdout=stdout, stderr=stderr, exit_code=exit_code, duration_ms=1)

    def run_command(self, command, **_kw):
        self.calls.append(command)
        return self._r


def _strategy_and_ctx(monkeypatch, executor, *, source, vuln_id, file_path, tests):
    strat = CodeEditStrategy(config=FixerConfig(), emit_fn=lambda *a, **k: None)
    monkeypatch.setattr(strat, "_executor_for", lambda _ctx: executor)
    ctx = FixContext(
        fix_run_id=1,
        package_id=1,
        issue_id=1,
        pathway_index=0,
        agent_run_id="run-1",
        package={},
        pathway={"validation_tests": tests},
        issue={"source": source, "source_vuln_id": vuln_id},
        file_path=file_path,
        working_directory="/opt/vuln-labs/appsec-lab",
        target_instance_id="i-test",
    )
    return strat, ctx


def test_rescan_runs_even_when_sa3_emitted_no_tests(monkeypatch):
    ex = _FakeExecutor(stdout=_semgrep(results=[{"check_id": "weak-hash-md5"}]), exit_code=1)
    strat, ctx = _strategy_and_ctx(
        monkeypatch,
        ex,
        source="semgrep-ec2",
        vuln_id="weak-hash-md5",
        file_path=APPSEC_FILE,
        tests=[],
    )
    results = strat.validate(ctx)
    assert len(results) == 1 and results[0].is_rescan and not results[0].passed
    assert "semgrep-rules.yaml" in ex.calls[0]


def test_sa3_command_is_never_executed_for_supported_scanner(monkeypatch):
    bad = {
        "name": "rescan",
        "method": "cli",
        "command": "semgrep --config /nonexistent.yaml x.py | grep -c rule || true",
        "expected": "0",
    }
    ex = _FakeExecutor(stdout=_semgrep(), exit_code=0)
    strat, ctx = _strategy_and_ctx(
        monkeypatch,
        ex,
        source="semgrep-ec2",
        vuln_id="weak-hash-md5",
        file_path=APPSEC_FILE,
        tests=[bad],
    )
    results = strat.validate(ctx)
    assert len(results) == 1 and results[0].passed
    assert all("nonexistent" not in c and "| grep" not in c for c in ex.calls)


def test_rescan_added_when_sa3_tests_have_no_scanner(monkeypatch):
    only_syntax = {
        "name": "syntax",
        "method": "cli",
        "command": "python3 -m py_compile auth.py",
        "expected": "",
    }
    ex = _FakeExecutor(stdout="", exit_code=0)  # semgrep printing nothing must not pass
    strat, ctx = _strategy_and_ctx(
        monkeypatch,
        ex,
        source="semgrep-ec2",
        vuln_id="weak-hash-md5",
        file_path=APPSEC_FILE,
        tests=[only_syntax],
    )
    rescans = [r for r in strat.validate(ctx) if r.is_rescan]
    assert len(rescans) == 1 and not rescans[0].passed


def test_scanner_crash_in_strategy_is_a_failed_rescan(monkeypatch):
    ex = _FakeExecutor(stdout="", stderr="FATAL: db", exit_code=1)
    strat, ctx = _strategy_and_ctx(
        monkeypatch, ex, source="trivy-fs-ec2", vuln_id=CVE, file_path=MANIFEST, tests=[]
    )
    results = strat.validate(ctx)
    assert len(results) == 1 and results[0].is_rescan and not results[0].passed


# ---------------------------------------------------------------- trivy-fs output limit
def test_trivy_fs_asks_for_a_compact_report():
    # Remote output arrives via SSM, capped at 24,000 characters; the full JSON
    # report for the appsec lab is ~620,000. The builder asks for one line per
    # vulnerability instead.
    cmd = _plan("trivy-fs-ec2", CVE, MANIFEST).command
    assert "--format template" in cmd and "--format json" not in cmd


def test_trivy_fs_truncated_report_fails_closed():
    assert (
        not _plan("trivy-fs-ec2", CVE, MANIFEST).parser(_trivy_fs("CVE-1", end=False), "", 0).passed
    )


def test_trivy_fs_malformed_line_fails_closed():
    out = "VOP_TRIVY_FS_BEGIN\ngarbage line\nVOP_TRIVY_FS_END\n"
    assert not _plan("trivy-fs-ec2", CVE, MANIFEST).parser(out, "", 0).passed


def test_trivy_fs_counts_only_its_own_cve():
    v = _plan("trivy-fs-ec2", CVE, MANIFEST).parser(_trivy_fs(CVE, "CVE-1", CVE), "", 0)
    assert not v.passed and v.count == 2
