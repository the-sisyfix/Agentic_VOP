"""An edit must not introduce undefined names (Python).

Replays the semgrep run where `SECRET_KEY = os.getenv(...)` was written into
auth.py, which never imports os: the re-scan passed and py_compile passed, but
the module would crash with NameError. The script under test is the one that
runs on the target (executed here via subprocess).
"""

import shlex
import subprocess
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from app.agents.fixer import orchestrator
from app.agents.fixer.config import FixerConfig
from app.agents.fixer.models import BackupResult, FixContext, PreFlightResult, ValidationResult
from app.agents.fixer.strategies import code_integrity as ci
from app.agents.fixer.strategies.code_edit_strategy import CodeEditStrategy

AUTH_BEFORE = '''"""auth"""
import hashlib
import hmac

SECRET_KEY = "super-secret-key-12345"

def sign(user_id):
    data = f"{user_id}:{SECRET_KEY}"
    return hmac.new(SECRET_KEY.encode(), data.encode(), hashlib.sha256).hexdigest()
'''


def _verdict(tmp_path, before, after):
    b, a = tmp_path / "before.py", tmp_path / "after.py"
    b.write_text(before)
    a.write_text(after)
    r = subprocess.run(
        shlex.split(ci.build_command(str(b), str(a))), capture_output=True, text=True
    )
    return ci.parse(r.stdout, r.stderr, r.returncode)


def test_the_reported_edit_is_caught(tmp_path):
    after = AUTH_BEFORE.replace(
        'SECRET_KEY = "super-secret-key-12345"', 'SECRET_KEY = os.getenv("SECRET_KEY")'
    )
    v = _verdict(tmp_path, AUTH_BEFORE, after)
    assert not v.passed and "os" in v.note and "NameError" in v.note


def test_the_same_edit_with_the_import_passes(tmp_path):
    after = AUTH_BEFORE.replace("import hmac", "import hmac\nimport os").replace(
        'SECRET_KEY = "super-secret-key-12345"', 'SECRET_KEY = os.getenv("SECRET_KEY")'
    )
    assert _verdict(tmp_path, AUTH_BEFORE, after).passed


def test_pre_existing_undefined_names_do_not_block(tmp_path):
    before = AUTH_BEFORE + "\ndef broken():\n    return undefined_thing\n"
    after = before.replace('SECRET_KEY = "super-secret-key-12345"', "SECRET_KEY = 'x'")
    assert _verdict(tmp_path, before, after).passed


@pytest.mark.parametrize(
    "after",
    [
        "import os as o\nX = o.getenv('X')\n",
        "from os import getenv\nX = getenv('X')\n",
        "def f(os):\n    return os.getenv('X')\n",
        "try:\n    pass\nexcept Exception as os:\n    print(os)\n",
        "[os for os in range(3)]\n",
        "def f():\n    global os\n    os = 1\n",
        "if (os := 1):\n    print(os)\n",
        "class os:\n    pass\nprint(os)\n",
    ],
)
def test_names_bound_any_legitimate_way_are_defined(tmp_path, after):
    assert _verdict(tmp_path, "x = 1\n", after).passed


def test_edit_that_breaks_syntax_fails(tmp_path):
    v = _verdict(
        tmp_path, AUTH_BEFORE, AUTH_BEFORE.replace("def sign(user_id):", "def sign(user_id")
    )
    assert not v.passed and "does not parse" in v.note


def test_star_import_is_not_judged(tmp_path):
    v = _verdict(tmp_path, "from os import *\n", "from os import *\nX = getenv('X')\n")
    assert v.passed and "not checked" in v.note


def test_unparseable_original_is_not_judged(tmp_path):
    v = _verdict(tmp_path, "def broken(:\n", "x = os.getenv('X')\n")
    assert v.passed and "not checked" in v.note


def test_no_source_text_in_output(tmp_path):
    after = AUTH_BEFORE.replace(
        'SECRET_KEY = "super-secret-key-12345"', 'SECRET_KEY = os.getenv("SECRET_KEY")'
    )
    b, a = tmp_path / "b.py", tmp_path / "a.py"
    b.write_text(AUTH_BEFORE)
    a.write_text(after)
    out = subprocess.run(
        shlex.split(ci.build_command(str(b), str(a))), capture_output=True, text=True
    ).stdout
    assert "super-secret" not in out


@pytest.mark.parametrize(
    "stdout,code", [("", 0), ("garbage", 0), ("{}", 0), ('{"status":"ok"}', 1)]
)
def test_unreadable_result_fails_closed(stdout, code):
    assert not ci.parse(stdout, "", code).passed


@pytest.mark.parametrize(
    "path,applies",
    [("/x/a.py", True), ("/x/main.tf", False), ("/x/requirements.txt", False), (None, False)],
)
def test_python_files_only(path, applies):
    assert ci.applies_to(path) is applies


# ---------------------------------------------------------------- strategy + orchestrator
class _Box:
    """Fake target: semgrep reports a clean file; the integrity script really runs."""

    def run_command(self, command, **_kw):
        if command.startswith("python3 -c"):
            r = subprocess.run(shlex.split(command), capture_output=True, text=True)
            return SimpleNamespace(
                stdout=r.stdout, stderr=r.stderr, exit_code=r.returncode, duration_ms=1
            )
        return SimpleNamespace(
            stdout='{"results": [], "errors": []}', stderr="", exit_code=0, duration_ms=1
        )


def _validate(monkeypatch, tmp_path, after, *, source="semgrep-ec2"):
    b, a = tmp_path / "auth.py.bak", tmp_path / "auth.py"
    b.write_text(AUTH_BEFORE)
    a.write_text(after)
    s = CodeEditStrategy(config=FixerConfig(), emit_fn=lambda *a, **k: None)
    monkeypatch.setattr(s, "_executor_for", lambda _ctx: _Box())
    ctx = FixContext(
        fix_run_id=1,
        package_id=1,
        issue_id=1,
        pathway_index=0,
        agent_run_id="r",
        package={},
        pathway={"validation_tests": []},
        issue={"source": source, "source_vuln_id": "hardcoded-secret-key"},
        file_path=str(a),
        working_directory=str(tmp_path),
        target_instance_id="i",
        backup_reference=str(b),
    )
    return s.validate(ctx)


def test_validate_adds_a_blocking_integrity_result(monkeypatch, tmp_path):
    bad = AUTH_BEFORE.replace(
        'SECRET_KEY = "super-secret-key-12345"', 'SECRET_KEY = os.getenv("SECRET_KEY")'
    )
    results = _validate(monkeypatch, tmp_path, bad)
    rescan = next(r for r in results if r.is_rescan)
    gate = next(r for r in results if r.blocking)
    assert rescan.passed and not gate.passed  # scanner happy, code broken


def test_no_integrity_gate_for_unjudged_scanners(monkeypatch, tmp_path):
    results = _validate(monkeypatch, tmp_path, AUTH_BEFORE, source="checkov-ec2")
    assert not any(r.blocking for r in results)


class _S:
    def __init__(self, results):
        self.results, self.ran = results, []

    def pre_flight_check(self, ctx):
        return PreFlightResult(ready=True, checks=[])

    def baseline_rescan(self, ctx):
        return None

    def backup(self, ctx):
        return BackupResult(backup_reference="", backup_type="none", created_at=datetime.now(UTC))

    def execute(self, ctx):
        return []

    def validate(self, ctx):
        return self.results

    def rollback(self, ctx):
        self.ran.append("rollback")
        return []


def _vr(name, passed, *, rescan=False, blocking=False):
    return ValidationResult(
        test_name=name,
        method="cli",
        command="",
        expected="",
        actual="",
        passed=passed,
        is_rescan=rescan,
        blocking=blocking,
        comparison_note="n",
    )


def test_blocking_failure_rolls_back_even_when_rescan_passed(monkeypatch):
    monkeypatch.setattr(orchestrator, "check_run_health", lambda *a, **k: None)
    monkeypatch.setattr(orchestrator, "set_status", lambda *a, **k: None)
    monkeypatch.setattr(orchestrator, "run_preflight_rewrite", lambda ctx, emit: (ctx.pathway, []))
    s = _S([_vr("rescan", True, rescan=True), _vr("Code integrity", False, blocking=True)])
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
    out = orchestrator._run_lifecycle(
        None,
        1,
        s,
        ctx,
        emit_fn=lambda *a, **k: None,
        started_at=datetime.now(UTC),
        timeout_seconds=60,
    )
    assert s.ran == ["rollback"] and "Code integrity" in out.error_message
