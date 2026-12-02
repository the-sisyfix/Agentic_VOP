"""What SA-3 is told about a container-image finding.

The fix shape must follow from where the vulnerable package comes from
(Dockerfile pin vs base image), not from one fixed recipe, and SA-3 must not
be taught the masked `| grep -c ... || true` re-scan.
"""

from types import SimpleNamespace

import pytest

from app.agents.remediation.agent_v2 import (
    _image_finding_facts,
    container_image_execution_context,
)

ISSUE = {
    "source": "trivy-image-ec2",
    "source_vuln_id": "CVE-2025-4802",
    "file_path": "/opt/vuln-labs/infra-lab/Dockerfile",
    "working_directory": "/opt/vuln-labs/infra-lab",
    "resource_name": "vuln-lab-image:latest",
    "raw_finding_id": 7,
}


class _Sb:
    def __init__(self, raw):
        self.raw = raw

    def table(self, _name):
        return self

    def select(self, *_a):
        return self

    def eq(self, *_a):
        return self

    def limit(self, *_a):
        return self

    def execute(self):
        return SimpleNamespace(data=[{"raw": self.raw}])


def test_covers_pinned_and_inherited_packages_and_base_bump():
    approach = container_image_execution_context(ISSUE)["fix_approach"]
    assert "remove the pin" in approach
    assert "inherited from the base image" in approach and "--only-upgrade" in approach
    assert "base image tag whose OS release ships fixed_version" in approach


def test_no_masked_rescan_guidance():
    ctx = container_image_execution_context(ISSUE)
    text = repr(ctx)
    assert "|| true" not in ctx["rescan_command"] and "grep" not in ctx["rescan_command"]
    assert "Never pipe it to grep" in ctx["rescan_filter_note"]
    assert "grep -c without || true" not in text
    assert "just remove the pin" not in text  # the old single recipe


def test_registry_paths_used_and_mangled_path_falls_back():
    ctx = container_image_execution_context(ISSUE)
    assert ctx["dockerfile_path"] == "/opt/vuln-labs/infra-lab/Dockerfile"
    assert ctx["image_ref"] == "vuln-lab-image:latest"
    java = {
        **ISSUE,
        "file_path": "/opt/vuln-labs/java-image-lab/Dockerfile",
        "working_directory": "/opt/vuln-labs/java-image-lab",
        "resource_name": "vuln-java-image:latest",
    }
    assert "java-image-lab" in container_image_execution_context(java)["rebuild_command"]
    mangled = {**ISSUE, "file_path": "/opt/vuln-labs/cspm-lab/vuln-java-image:latest"}
    assert container_image_execution_context(mangled)["dockerfile_path"].endswith("/Dockerfile")


def test_registry_recipe_is_not_passed_to_sa3():
    # A hand-written per-lab recipe must not override the Dockerfile and the facts.
    ctx = container_image_execution_context({**ISSUE, "fix_pattern": "ONLY use tomcat 9.0.31"})
    assert "ONLY use tomcat 9.0.31" not in repr(ctx)


def test_scanner_facts_from_raw_finding():
    raw = {
        "PkgName": "libc6",
        "InstalledVersion": "2.31-0ubuntu9.17",
        "FixedVersion": "2.31-0ubuntu9.18",
        "Status": "fixed",
        "Description": "long text that is not passed",
    }
    facts = _image_finding_facts(_Sb(raw), ISSUE)
    assert facts == {
        "package": "libc6",
        "installed_version": "2.31-0ubuntu9.17",
        "fixed_version": "2.31-0ubuntu9.18",
        "fix_status": "fixed",
    }
    ctx = container_image_execution_context(ISSUE, facts)
    assert ctx["scanner_finding"]["fixed_version"] == "2.31-0ubuntu9.18"


def test_scanner_facts_from_normalized_raw_finding():
    # The scan server stores trivy findings with snake_case keys.
    raw = {
        "pkg_name": "libc6",
        "installed_version": "2.31-0ubuntu9.17",
        "fixed_version": "2.31-0ubuntu9.18",
        "target": "vuln-lab-image:latest (ubuntu 20.04)",
        "description": "not passed",
    }
    facts = _image_finding_facts(_Sb(raw), ISSUE)
    assert facts["fixed_version"] == "2.31-0ubuntu9.18"
    assert facts["scan_target"] == "vuln-lab-image:latest (ubuntu 20.04)"
    assert "description" not in facts


def test_facts_fall_back_to_issue_package_and_survive_db_errors():
    class _Broken(_Sb):
        def execute(self):
            raise RuntimeError("db down")

    issue = {**ISSUE, "package": {"name": "openssl", "version": "1.1.1f-1ubuntu2"}}
    assert _image_finding_facts(_Broken({}), issue) == {
        "package": "openssl",
        "installed_version": "1.1.1f-1ubuntu2",
    }
    assert _image_finding_facts(None, {"source": "trivy-image"}) is None


def _report(*rows, end=True):
    body = "\nTARGET\t29\tvuln-lab-image:latest (ubuntu 20.04)"
    body += "".join(
        f"\nMATCH\t{p}\t{i}\t{f}\tvuln-lab-image:latest (ubuntu 20.04)" for p, i, f in rows
    )
    return "VOP_TRIVY_IMAGE_BEGIN" + body + ("\nVOP_TRIVY_IMAGE_END\n" if end else "\n")


def _patch_scan(monkeypatch, stdout, exit_code=0):
    from app.agents.fixer import orchestrator
    from app.agents.fixer.tools import remote_exec

    class _Ex:
        def __init__(self, *a, **k):
            pass

        def run_command(self, command, **_kw):
            assert command.startswith("trivy image") and "--image-src docker" in command
            return SimpleNamespace(stdout=stdout, stderr="", exit_code=exit_code)

    monkeypatch.setattr(remote_exec, "RemoteExecutor", _Ex)
    monkeypatch.setattr(orchestrator, "_resolve_target_instance_id", lambda *a: "i-test")


def test_sa3_gets_every_package_carrying_the_cve(monkeypatch):
    from app.agents.remediation.agent_v2 import _image_cve_packages

    _patch_scan(
        monkeypatch,
        _report(
            ("libc-bin", "2.31-0ubuntu9.17", "2.31-0ubuntu9.18"),
            ("libc6", "2.31-0ubuntu9.17", "2.31-0ubuntu9.18"),
        ),
    )
    assert _image_cve_packages(ISSUE) == [
        "libc-bin 2.31-0ubuntu9.17 (fixed in 2.31-0ubuntu9.18)",
        "libc6 2.31-0ubuntu9.17 (fixed in 2.31-0ubuntu9.18)",
    ]


@pytest.mark.parametrize(("stdout", "code"), [("", 1), ("VOP_TRIVY_IMAGE_BEGIN\nTARGET", 0)])
def test_no_package_list_when_scan_fails_or_is_incomplete(monkeypatch, stdout, code):
    from app.agents.remediation.agent_v2 import _image_cve_packages

    _patch_scan(monkeypatch, stdout, code)
    assert _image_cve_packages(ISSUE) is None


def test_no_live_scan_for_unsupported_image_scanners():
    from app.agents.remediation.agent_v2 import _image_cve_packages

    assert _image_cve_packages({**ISSUE, "source": "grype-image"}) is None


def test_fixed_version_is_a_minimum_not_an_install_target():
    approach = container_image_execution_context(ISSUE)["fix_approach"]
    assert "MINIMUM safe version" in approach and "--only-upgrade" in approach
