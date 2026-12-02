"""SA-4 judging for container-image findings (trivy-image, -java, -python).

Covers:
  * the pre-edit baseline: present / absent / error from the image re-scan;
  * the post-fix re-scan always runs, through the shared fail-closed judge
    (stamped with the judge version), even when SA-3 asked for none;
  * steps SA-4 skipped without running are never counted as the edit.
"""

from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from app.agents.fixer.config import FixerConfig
from app.agents.fixer.models import FixContext
from app.agents.fixer.orchestrator import _MUTATING_COMMAND_RE
from app.agents.fixer.strategies import rescan_builder as rb
from app.agents.fixer.strategies.image_strategy import ImageStrategy

CVE = "CVE-2021-37600"
DOCKERFILE = "/opt/vuln-labs/python-image-lab/Dockerfile"
SOURCES = ["trivy-image-ec2", "trivy-image-java-ec2", "trivy-image-python-ec2"]


def _report(*packages, targets=1):
    body = "".join("\nTARGET\t40\timg (debian 10.13)" for _ in range(targets))
    body += "".join(f"\nMATCH\t{p}\t1.0\t1.1\timg (debian 10.13)" for p in packages)
    return "VOP_TRIVY_IMAGE_BEGIN" + body + "\nVOP_TRIVY_IMAGE_END\n"


class _Executor:
    def __init__(self, scan=("", "", 0), other=("", "", 0)):
        self.scan, self.other, self.calls = scan, other, []

    def run_command(self, command, **kw):
        self.calls.append((command, kw.get("timeout_s")))
        out, err, code = self.scan if command.startswith("trivy image") else self.other
        return SimpleNamespace(stdout=out, stderr=err, exit_code=code, duration_ms=1)


def _ctx(source, tests=(), steps=()):
    return FixContext(
        fix_run_id=1,
        package_id=1,
        issue_id=1,
        pathway_index=0,
        agent_run_id="run-1",
        package={},
        pathway={"validation_tests": list(tests), "remediation_steps": list(steps)},
        issue={"source": source, "source_vuln_id": CVE},
        file_path=DOCKERFILE,
        working_directory="/opt/vuln-labs/python-image-lab",
        target_instance_id="i-test",
    )


def _strategy(monkeypatch, executor):
    s = ImageStrategy(config=FixerConfig(), emit_fn=lambda *a, **k: None)
    monkeypatch.setattr(s, "_executor", lambda _ctx: executor)
    return s


# ---------------------------------------------------------------- baseline
@pytest.mark.parametrize("source", SOURCES)
def test_baseline_present_when_cve_in_image(monkeypatch, source):
    ex = _Executor(scan=(_report("util-linux"), "", 0))
    v = _strategy(monkeypatch, ex).baseline_rescan(_ctx(source))
    assert v.state == "present"
    assert v.result.judge == rb.JUDGE_TAG and v.result.phase == "baseline"


@pytest.mark.parametrize("source", SOURCES)
def test_baseline_absent_when_cve_gone(monkeypatch, source):
    # e.g. a sibling CVE's base-image bump already removed this one.
    ex = _Executor(scan=(_report(), "", 0))
    assert _strategy(monkeypatch, ex).baseline_rescan(_ctx(source)).state == "absent"


@pytest.mark.parametrize(
    "scan",
    [
        ("", "image not found in docker daemon", 1),
        (_report("util-linux")[:60], "", 0),  # truncated
        (_report(targets=0), "", 0),  # nothing analysed
    ],
)
def test_baseline_error_never_reads_as_absent(monkeypatch, scan):
    v = _strategy(monkeypatch, _Executor(scan=scan)).baseline_rescan(_ctx("trivy-image-ec2"))
    assert v.state == "error"


def test_image_rescan_gets_the_image_scan_timeout(monkeypatch):
    ex = _Executor(scan=(_report(), "", 0))
    _strategy(monkeypatch, ex).baseline_rescan(_ctx("trivy-image-java-ec2"))
    (_cmd, timeout), *_ = ex.calls
    assert timeout >= 600


# ---------------------------------------------------------------- post-fix re-scan
def test_rescan_added_when_plan_has_none(monkeypatch):
    ex = _Executor(scan=(_report("util-linux"), "", 0), other=("Python 3.8", "", 0))
    tests = [{"name": "version", "command": "docker run --rm img python -V", "expected": "3.8"}]
    results = _strategy(monkeypatch, ex).validate(_ctx("trivy-image-python-ec2", tests))
    rescans = [r for r in results if r.is_rescan]
    assert len(rescans) == 1 and not rescans[0].passed
    assert rescans[0].judge == rb.JUDGE_TAG and rescans[0].judged_id == CVE


def test_sa3_rescan_command_replaced_by_builder(monkeypatch):
    ex = _Executor(scan=(_report(), "", 0))
    tests = [
        {
            "name": "rescan",
            "command": "trivy image vuln-python-image:latest | grep -c CVE || true",
            "expected": "0",
            "is_rescan": True,
        }
    ]
    results = _strategy(monkeypatch, ex).validate(_ctx("trivy-image-python-ec2", tests))
    assert [r.passed for r in results if r.is_rescan] == [True]
    ran = [c for c, _t in ex.calls]
    assert not any("|| true" in c for c in ran)
    assert all("--image-src docker" in c for c in ran if c.startswith("trivy image"))
    assert results[0].phase == "post_fix"


# ---------------------------------------------------------------- skipped steps
def test_already_fixed_sed_is_skipped_not_counted_as_edit(monkeypatch):
    s = _strategy(monkeypatch, _Executor())
    monkeypatch.setattr(s, "_check_already_fixed", lambda *a: True)
    sed = f"sed -i 's/FROM a/FROM b/' {DOCKERFILE}"
    ctx = _ctx("trivy-image-ec2", steps=[{"step": f"Edit.\n\nCommand:\n    {sed}\n"}])
    (step,) = s.execute(ctx)
    assert step.status == "skipped" and "already_fixed" in step.stdout
    assert not _MUTATING_COMMAND_RE.search(step.command or "")


# ---------------------------------------------------------------- no-op edits
class _DigestExecutor:
    """Dockerfile hash changes only when `changes` is set; every other command succeeds."""

    def __init__(self, changes):
        self.changes, self.edited = changes, False

    def run_command(self, command, **_kw):
        if command.startswith("sha256sum"):
            h = ("b" if self.edited and self.changes else "a") * 64
            return SimpleNamespace(stdout=f"{h}  {DOCKERFILE}\n", stderr="", exit_code=0)
        if command.startswith("sed -i"):
            self.edited = True
        now = datetime.now(UTC)
        return SimpleNamespace(
            stdout="0", stderr="", exit_code=0, duration_ms=1, started_at=now, finished_at=now
        )


@pytest.mark.parametrize(("changes", "status"), [(False, "skipped"), (True, "success")])
def test_dockerfile_edit_that_changes_nothing_is_not_an_edit(monkeypatch, changes, status):
    s = _strategy(monkeypatch, _DigestExecutor(changes))
    monkeypatch.setattr(s, "_hallucinated_docker_tag_reason", lambda *a: None)
    sed = f"sed -i 's/openssl=1.1.1f-1ubuntu2/openssl libc6=2.31-0ubuntu9.18/' {DOCKERFILE}"
    ctx = _ctx("trivy-image-ec2", steps=[{"step": f"Edit.\n\nCommand:\n    {sed}\n"}])
    (step,) = s.execute(ctx)
    assert step.status == status
    if status == "skipped":
        assert "edit changed nothing" in step.stdout
        assert not _MUTATING_COMMAND_RE.search(step.command or "")


# ---------------------------------------------------------------- which image
@pytest.mark.parametrize(
    ("source", "target", "expected"),
    [
        # pip/jar findings: Trivy's target is the language, not the image
        ("trivy-image-python-ec2", "Python", "vuln-python-image:latest"),
        ("trivy-image-java-ec2", "Java", "vuln-java-image:latest"),
        ("trivy-image-ec2", "vuln-lab-image:latest (ubuntu 20.04)", "vuln-lab-image:latest"),
        ("grype-image", "registry.local/app:1.2 (alpine 3.19)", "registry.local/app:1.2"),
        ("grype-image", "Python", None),  # unknown: no guessing
    ],
)
def test_image_ref_resolution(source, target, expected):
    assert rb.image_ref_for(source, target) == expected


def _image_ctx(source, resource_name):
    return _ctx(source).model_copy(update={"resource_name": resource_name})


def test_python_finding_backs_up_and_rolls_back_the_python_image(monkeypatch):
    s = _strategy(monkeypatch, _Executor())
    ctx = _image_ctx("trivy-image-python-ec2", "Python")
    assert s._image_ref(ctx) == "vuln-python-image:latest"
    assert s._image_ref_problem(ctx) is None


def test_unknown_or_conflicting_image_is_refused(monkeypatch):
    s = _strategy(monkeypatch, _Executor())
    assert "no image known" in s._image_ref_problem(_image_ctx("grype-image", "Python"))
    clash = _image_ctx("trivy-image-python-ec2", "vuln-lab-image:latest (ubuntu 20.04)")
    assert "judged on" in s._image_ref_problem(clash)


def test_sa3_told_the_same_image_sa4_judges():
    from app.agents.remediation.agent_v2 import container_image_execution_context

    issue = {
        "source": "trivy-image-python-ec2",
        "resource_name": "Python",
        "file_path": "/opt/vuln-labs/python-image-lab/Dockerfile",
        "working_directory": "/opt/vuln-labs/python-image-lab",
    }
    ctx = container_image_execution_context(issue)
    assert ctx["image_ref"] == "vuln-python-image:latest"
    assert "-t vuln-python-image:latest" in ctx["rebuild_command"]
