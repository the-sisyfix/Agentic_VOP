"""Structured-edit blocks must parse before a plan is dispatched to SA-4.

Replays the semgrep run where the command-injection package's #EDIT_FILE JSON
was never closed: SA-4 skipped the edit, nothing changed, and the fix run was
spent on a guaranteed rollback.
"""

import json
from types import SimpleNamespace

from app.agents.remediation.plan_validators import has_errors, validate_package

GOOD = "#EDIT_FILE\n" + json.dumps(
    {
        "path": "/opt/x/api_client.py",
        "old_text": 'os.system("ping -c 1 " + host)',
        "new_text": "subprocess.run(['ping', host])",
    }
)
UNCLOSED = '#EDIT_FILE\n{"path": "/opt/x/api_client.py", "old_text": "os.system(", "new_text": "x"'
VERIFY_UNCLOSED = '#VERIFY_ABSENT\n{"path": "/opt/x/api_client.py", "pattern": "os.system("'


def _pkg(*pathways, recommended=0):
    return SimpleNamespace(
        recommended_pathway_index=recommended,
        pathways=[
            SimpleNamespace(
                remediation_steps=[SimpleNamespace(step=t) for t in steps], validation_tests=[]
            )
            for steps in pathways
        ],
    )


def _checks(issues):
    return {(i.check, i.severity) for i in issues}


def test_plan_whose_only_edit_does_not_parse_is_rejected():
    issues = validate_package(_pkg(["cp a a.bak", UNCLOSED]), primary_issue={}, family="injection")
    assert ("no_applicable_edit", "error") in _checks(issues) and has_errors(issues)


def test_valid_edit_passes():
    issues = validate_package(_pkg(["cp a a.bak", GOOD]), primary_issue={}, family="injection")
    assert not {c for c, _ in _checks(issues)} & {"malformed_edit_file", "no_applicable_edit"}


def test_one_bad_edit_among_good_ones_is_only_a_warning():
    # SA-4 isolates a malformed edit in a batch; the valid ones still apply.
    issues = validate_package(_pkg([GOOD, UNCLOSED]), primary_issue={}, family="injection")
    assert ("malformed_edit_file", "warning") in _checks(issues)
    assert not has_errors(issues)


def test_malformed_verify_is_a_warning():
    issues = validate_package(_pkg([GOOD, VERIFY_UNCLOSED]), primary_issue={}, family="injection")
    assert ("malformed_verify_absent", "warning") in _checks(issues) and not has_errors(issues)


def test_broken_alternative_pathway_does_not_reject_a_good_plan():
    issues = validate_package(
        _pkg([GOOD], [UNCLOSED], recommended=0), primary_issue={}, family="injection"
    )
    assert ("no_applicable_edit", "warning") in _checks(issues) and not has_errors(issues)


def test_broken_recommended_pathway_rejects_the_plan():
    issues = validate_package(
        _pkg([GOOD], [UNCLOSED], recommended=1), primary_issue={}, family="injection"
    )
    assert has_errors(issues)


def test_plans_without_structured_edits_are_unaffected():
    # IaC / image / OS plans use shell steps; this validator has nothing to say.
    issues = validate_package(
        _pkg(["sed -i 's/a/b/' main.tf", "terraform validate"]),
        primary_issue={},
        family="public_exposure",
    )
    assert not {c for c, _ in _checks(issues)} & {
        "malformed_edit_file",
        "no_applicable_edit",
        "malformed_verify_absent",
    }
