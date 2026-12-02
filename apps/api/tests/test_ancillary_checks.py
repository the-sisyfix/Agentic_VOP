"""A failed text-search check after an edit landed must not override the re-scan.

Replays the semgrep run where the command-injection edit applied and the
vulnerable call was verified gone, then SA-3's `grep -q 'subprocess.run(["ping", ...'`
(unescaped regex brackets) exited 1 and the run rolled back without ever
re-scanning. Compilers and other gates must still halt.
"""

import json
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from app.agents.fixer import orchestrator
from app.agents.fixer.config import FixerConfig
from app.agents.fixer.models import BackupResult, FixContext, PreFlightResult, StepResult
from app.agents.fixer.strategies.base import is_text_assertion
from app.agents.fixer.strategies.code_edit_strategy import CodeEditStrategy

FILE = "/opt/vuln-labs/appsec-lab/api_client.py"
EDIT = "#EDIT_FILE\n" + json.dumps(
    {
        "path": FILE,
        "old_text": 'os.system("ping -c 1 " + host)',
        "new_text": 'subprocess.run(["ping", host])',
    }
)
BAD_GREP = "grep -q 'subprocess.run([\"ping\", host])' " + FILE


def _step(cmd, title="Do it."):
    return {"step": f"{title}\n\n```bash\n{cmd}\n```"}


class _Ex:
    def __init__(self, fail=()):
        self.fail, self.calls = tuple(fail), []

    def run_command(self, command, **_kw):
        self.calls.append(command)
        code = 1 if any(command.startswith(f) for f in self.fail) else 0
        out = "EDIT_OK" if command.startswith("EDIT_PATH=") else ""
        now = datetime.now(UTC)
        return SimpleNamespace(
            stdout=out,
            stderr="",
            exit_code=code,
            duration_ms=1,
            started_at=now,
            finished_at=now,
            ssm_command_id=None,
        )


def _run(monkeypatch, steps, *, fail=(), source="semgrep-ec2"):
    s = CodeEditStrategy(config=FixerConfig(), emit_fn=lambda *a, **k: None)
    ex = _Ex(fail)
    monkeypatch.setattr(s, "_executor_for", lambda _ctx: ex)
    ctx = FixContext(
        fix_run_id=1,
        package_id=1,
        issue_id=1,
        pathway_index=0,
        agent_run_id="r",
        package={},
        pathway={
            "remediation_steps": steps,
            "validation_tests": [
                {"name": "rescan", "method": "cli", "command": "semgrep scan x", "expected": "0"}
            ],
        },
        issue={"source": source, "source_vuln_id": "rule"},
        file_path=FILE,
        working_directory="/opt/vuln-labs/appsec-lab",
        target_instance_id="i",
    )
    return s.execute(ctx), ex


def test_failed_text_check_after_edit_is_ancillary(monkeypatch):
    steps = [
        _step("cp a a.bak"),
        {"step": f"Edit.\n\n```\n{EDIT}\n```"},
        _step(BAD_GREP),
        _step("python3 -m py_compile " + FILE),
    ]
    results, ex = _run(monkeypatch, steps, fail=("grep",))
    grep = next(r for r in results if r.command.startswith("grep"))
    assert grep.status == "failed" and grep.ancillary
    assert any(c.startswith("python3 -m py_compile") for c in ex.calls)  # later steps still run


def test_failed_compile_still_halts(monkeypatch):
    steps = [
        {"step": f"Edit.\n\n```\n{EDIT}\n```"},
        _step("python3 -m py_compile " + FILE),
        _step("echo after"),
    ]
    results, ex = _run(monkeypatch, steps, fail=("python3 -m py_compile",))
    assert results[-1].status == "failed" and not results[-1].ancillary
    assert not any(c.startswith("echo after") for c in ex.calls)


def test_text_check_before_any_edit_still_halts(monkeypatch):
    results, _ = _run(
        monkeypatch, [_step(BAD_GREP), {"step": f"Edit.\n\n```\n{EDIT}\n```"}], fail=("grep",)
    )
    assert results[-1].status == "failed" and not results[-1].ancillary


@pytest.mark.parametrize("source", ["checkov-ec2", "trivy-os-ec2"])
def test_other_scanners_keep_halting(monkeypatch, source):
    # Only findings judged by the authoritative re-scan get this behaviour.
    # (trivy-image findings route to ImageStrategy, which never sets it.)
    steps = [{"step": f"Edit.\n\n```\n{EDIT}\n```"}, _step(BAD_GREP)]
    results, _ = _run(monkeypatch, steps, fail=("grep",), source=source)
    assert results[-1].status == "failed" and not results[-1].ancillary


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        ("grep -q 'x' f", True),
        ("! grep -qF 'x' f", True),
        ("rg 'x' f", True),
        ("grep x f | wc -l", False),
        ("grep x f && rm f", False),
        ("grep x f > out", False),
        ("grep $(cat f) g", False),
        ("python3 -m py_compile f", False),
        ("terraform validate", False),
        ("cat > f << EOF", False),
    ],
)
def test_text_assertion_classifier(cmd, expected):
    assert is_text_assertion(cmd) is expected


# ---------------------------------------------------------------- orchestrator
def _now():
    return datetime.now(UTC)


def _sr(n, status, *, ancillary=False, mutating=False, cmd="x"):
    return StepResult(
        step_num=n,
        action="a",
        command=cmd,
        status=status,
        started_at=_now(),
        finished_at=_now(),
        ancillary=ancillary,
        mutating=mutating,
    )


class _S:
    def __init__(self, steps):
        self.steps, self.ran = steps, []

    def pre_flight_check(self, ctx):
        return PreFlightResult(ready=True, checks=[])

    def baseline_rescan(self, ctx):
        return None

    def backup(self, ctx):
        return BackupResult(backup_reference="", backup_type="none", created_at=_now())

    def execute(self, ctx):
        return self.steps

    def validate(self, ctx):
        self.ran.append("validate")
        return []

    def rollback(self, ctx):
        self.ran.append("rollback")
        return []


def _lifecycle(monkeypatch, strategy):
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
    return orchestrator._run_lifecycle(
        None, 1, strategy, ctx, emit_fn=lambda *a, **k: None, started_at=_now(), timeout_seconds=60
    )


def test_orchestrator_goes_to_rescan_after_ancillary_failure(monkeypatch):
    s = _S([_sr(1, "success", mutating=True), _sr(2, "failed", ancillary=True)])
    _lifecycle(monkeypatch, s)
    assert s.ran[0] == "validate"


def test_orchestrator_still_rolls_back_on_a_real_failure(monkeypatch):
    s = _S([_sr(1, "success", mutating=True), _sr(2, "failed")])
    out = _lifecycle(monkeypatch, s)
    assert s.ran == ["rollback"] and out.error_step_number == 2
