"""Static validators for SA-3 output.

Catches deterministic LLM drift patterns BEFORE the plan is persisted +
dispatched to SA-4. Each broken plan we let through costs env2 60-180s of
wall-clock during rollback, so the ROI on cheap pre-flight checks is
enormous.

Validators return `ValidationIssue`s tagged `error` (block persistence) or
`warning` (log-only). Callers can choose to fail-hard or fail-soft based
on the highest severity returned.

Patterns caught (all observed in production drift):

  1. **no_op_sed** — `sed -i 's/openssl/openssl/'` — LHS == RHS. LLM
     emits an identity substitution as a placeholder when it doesn't know
     what to replace with. Fix runs report "success" but nothing changed.

  2. **wrong_tool_for_family** — `terraform state show vuln-image:latest`
     on an `image` family package. LLM reached for the wrong tool. Fixes
     always error; rollback fires immediately.

  3. **masked_failure** — test/validation commands ending in `|| true`
     or `2>/dev/null; exit 0`. LLM defensive habit that hides real errors
     the fixer's rescan gate depends on to trigger rollback.

  4. **rescan_cve_mismatch** — a validation command that greps for a CVE
     ID different from the finding's `source_vuln_id`. LLM substituted a
     "similar-looking" CVE. The finding never gets rescanned; wrong CVE
     may or may not pass; either way the pass/fail signal is meaningless.

Additional validators can plug in via `VALIDATORS` — same signature.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

# Guard against schema drift — pull the actual model class if importable,
# otherwise fall back to duck-typed dict access. Validators only need to
# see .pathways / .steps / .command / .code strings, so both shapes work.
try:
    from ..remediation.schema import RemediationPackage  # noqa: F401
except Exception:  # noqa: BLE001
    RemediationPackage = Any  # type: ignore[assignment,misc]


# =============================================================================
# Data types
# =============================================================================
@dataclass(frozen=True)
class ValidationIssue:
    check: str  # short slug: "no_op_sed", "wrong_tool_for_family", etc.
    severity: str  # "error" | "warning"
    message: str
    pathway_index: int
    step_index: int | None = None  # None when finding lives at pathway level


# =============================================================================
# Regexes — module-level compile so we don't pay per-package
# =============================================================================
# `sed -i 's/OLD/NEW/'` (also `-e`, no flag, escaped slashes, alt delimiters).
# Captures OLD and NEW so we can compare. Delimiter can be /, |, #, or , —
# matches whatever character follows the `s`.
_SED_SUB = re.compile(
    r"sed\s+(?:-i(?:\s+\S+)?|-e|-r|-E|--in-place=\S*)?\s*(?:['\"])?"
    r"s(?P<d>[/|#,])"
    r"(?P<lhs>(?:\\.|(?!(?P=d)).)*)"
    r"(?P=d)"
    r"(?P<rhs>(?:\\.|(?!(?P=d)).)*)"
    r"(?P=d)"
    r"[a-zA-Z0-9]*"  # flags: g, i, m, etc.
    r"(?:['\"])?",
)

# `... || true`, `... ; true`, `... || :`, `... 2>/dev/null; exit 0` — LLM
# patterns that swallow failure. We only flag when a command has NO business
# masking (test/validation), not general step commands.
_MASKED_FAILURE = re.compile(r"(\|\|\s*(?:true|:)\b|;\s*true\b|;\s*exit\s*0\b)")

# CVE identifier — anywhere in a command string.
_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,7}")

# terraform CLI invocation — matches `terraform <subcommand>` at word start
# regardless of prefix (cd; terraform / terraform ; etc.).
_TERRAFORM_CMD = re.compile(r"(?:^|[;&|\s])terraform\s+[a-z]", re.IGNORECASE)


# Steps that legitimately use `|| true`/`; exit 0`:
#   - backup steps (`cp foo foo.bak-... || true` — recovery on missing file)
#   - cleanup steps (`rm ... 2>/dev/null || true`)
# We detect these by keyword and skip the masked-failure check for them.
_MASK_ALLOWED_KEYWORDS = ("backup", "cleanup", "cleaning", "removing backup", "rm ")


# Families where terraform is the RIGHT tool. Anything not in this set
# should not use terraform commands.
_TERRAFORM_ALLOWED_FAMILIES = frozenset(
    {
        "public_exposure",  # IaC-managed AWS resources (S3, SG, IAM, KMS, ...)
        "network_exposure",
        "excessive_permissions",
        "unencrypted_storage",
        "misconfiguration",
    }
)


# =============================================================================
# Public API — run everything and return the flat list
# =============================================================================
def validate_package(
    pkg: Any,
    *,
    primary_issue: dict,
    family: str,
    ground_truth: dict[str, str] | None = None,
) -> list[ValidationIssue]:
    """Run all validators, return flat list of issues found.

    `ground_truth` maps absolute paths to their current content on the fix
    target; when given, structured edits are checked against it.
    Empty list == plan is clean.
    """
    issues: list[ValidationIssue] = []
    for pi, pathway in enumerate(_iter_pathways(pkg)):
        if ground_truth:
            try:
                issues.extend(_validate_edits_against_file(pathway, pi, ground_truth))
            except Exception as e:  # noqa: BLE001
                issues.append(
                    ValidationIssue(
                        check="validator_crashed:_validate_edits_against_file",
                        severity="warning",
                        message=f"{type(e).__name__}: {str(e)[:200]}",
                        pathway_index=pi,
                    )
                )
        for validator in _VALIDATORS:
            try:
                issues.extend(validator(pathway, pi, primary_issue, family))
            except Exception as e:  # noqa: BLE001
                # A validator crashing is a bug — don't let it hide real issues
                # or block a plan. Log via a synthetic warning.
                issues.append(
                    ValidationIssue(
                        check=f"validator_crashed:{validator.__name__}",
                        severity="warning",
                        message=f"{type(e).__name__}: {str(e)[:200]}",
                        pathway_index=pi,
                    )
                )
    # SA-4 executes only the recommended pathway. A pathway that can apply no
    # edit is fatal there; in an alternative pathway it is a warning, so a
    # good recommended plan is not discarded for a broken fallback.
    recommended = _recommended_index(pkg)
    return [
        ValidationIssue(i.check, "warning", i.message, i.pathway_index, i.step_index)
        if i.check == "no_applicable_edit" and i.pathway_index != recommended
        else i
        for i in issues
    ]


def _recommended_index(pkg: Any) -> int:
    val = getattr(pkg, "recommended_pathway_index", None)
    if val is None and isinstance(pkg, dict):
        val = pkg.get("recommended_pathway_index")
    return int(val or 0)


def has_errors(issues: list[ValidationIssue]) -> bool:
    return any(i.severity == "error" for i in issues)


def summary(issues: list[ValidationIssue]) -> str:
    """One-line summary suitable for a trace event."""
    if not issues:
        return "no validator issues"
    by_sev: dict[str, int] = {}
    for i in issues:
        by_sev[i.severity] = by_sev.get(i.severity, 0) + 1
    parts = [f"{n} {sev}" for sev, n in sorted(by_sev.items(), reverse=True)]
    return f"{sum(by_sev.values())} issue(s): {', '.join(parts)}"


# =============================================================================
# Individual validators
# =============================================================================
def _validate_no_op_sed(
    pathway: Any, pi: int, _primary: dict, _family: str
) -> list[ValidationIssue]:
    out: list[ValidationIssue] = []
    for si, step in enumerate(_iter_steps(pathway)):
        cmd = _step_command(step)
        if not cmd or "sed" not in cmd:
            continue
        for m in _SED_SUB.finditer(cmd):
            lhs = m.group("lhs")
            rhs = m.group("rhs")
            if lhs and lhs == rhs:
                out.append(
                    ValidationIssue(
                        check="no_op_sed",
                        severity="error",
                        message=(
                            f"step {si + 1} sed substitution is a no-op: "
                            f"s/{lhs[:40]}/{rhs[:40]}/ — LHS equals RHS, "
                            f"file will not be modified"
                        ),
                        pathway_index=pi,
                        step_index=si,
                    )
                )
    return out


def _validate_wrong_tool_for_family(
    pathway: Any, pi: int, _primary: dict, family: str
) -> list[ValidationIssue]:
    if family in _TERRAFORM_ALLOWED_FAMILIES:
        return []
    out: list[ValidationIssue] = []
    for si, step in enumerate(_iter_steps(pathway)):
        cmd = _step_command(step)
        if not cmd:
            continue
        if _TERRAFORM_CMD.search(cmd):
            out.append(
                ValidationIssue(
                    check="wrong_tool_for_family",
                    severity="error",
                    message=(
                        f"step {si + 1} uses `terraform` on a "
                        f"family={family!r} package — terraform is only "
                        f"valid for IaC families. Command starts: "
                        f"{cmd.strip()[:120]!r}"
                    ),
                    pathway_index=pi,
                    step_index=si,
                )
            )
    return out


def _validate_masked_failure(
    pathway: Any, pi: int, primary: dict, _family: str
) -> list[ValidationIssue]:
    from ..fixer.strategies import rescan_builder  # noqa: PLC0415

    # When SA-4 judges the finding with its own re-scan, a test SA-3 wrote
    # cannot make the fix pass, so a masked one is noise, not a hidden failure.
    sa4_judges = rescan_builder.is_supported((primary or {}).get("source") or "")
    out: list[ValidationIssue] = []
    for si, step in enumerate(_iter_steps(pathway)):
        cmd = _step_command(step)
        if not cmd:
            continue
        step_kind = _step_kind(step)
        # Skip backup/cleanup — masked failure is fine there.
        if step_kind and any(kw in step_kind.lower() for kw in _MASK_ALLOWED_KEYWORDS):
            continue
        text_blob = (step_kind or "") + " " + cmd
        if any(kw in text_blob.lower() for kw in _MASK_ALLOWED_KEYWORDS):
            continue
        m = _MASKED_FAILURE.search(cmd)
        if m:
            # For non-backup steps, masking failure defeats the rescan gate.
            # Report as warning — some legitimate uses exist (e.g. optional
            # cleanup after a scan) — so we surface but don't block.
            out.append(
                ValidationIssue(
                    check="masked_failure",
                    severity="warning",
                    message=(
                        f"step {si + 1} masks failure with {m.group(1)!r} — "
                        f"if this is a test/rescan/validation step, real "
                        f"failures will be hidden. Command: {cmd.strip()[:120]!r}"
                    ),
                    pathway_index=pi,
                    step_index=si,
                )
            )
    # Also inspect validation entries (structured tests). Note: `grep -c`
    # counting patterns legitimately use `|| true` to normalize grep's
    # "no match = nonzero exit" quirk — the count in stdout is the real
    # signal, not the exit code. Downgrade those to warning so real fixes
    # aren't blocked. True hidden failures (test command masked without
    # a counting pattern) stay as errors.
    for vi, test in enumerate(_iter_validation(pathway)):
        code = _step_command(test) or ""
        if not _MASKED_FAILURE.search(code):
            continue
        is_counting = bool(
            re.search(r"\bgrep\s+(?:-\S*c\S*|--count)\b", code) or re.search(r"\bwc\s+-l\b", code)
        )
        severity = "warning" if is_counting or sa4_judges else "error"
        if is_counting:
            note = " (counting pattern — count is the signal, not exit code)"
        elif sa4_judges:
            note = " (SA-4's own re-scan judges this finding; this test cannot make it pass)"
        else:
            note = ""
        out.append(
            ValidationIssue(
                check="masked_failure",
                severity=severity,
                message=(
                    f"validation test #{vi + 1} masks failure{note}. Test: {code.strip()[:120]!r}"
                ),
                pathway_index=pi,
            )
        )
    return out


def _validate_rescan_cve_match(
    pathway: Any, pi: int, primary: dict, _family: str
) -> list[ValidationIssue]:
    """For CVE-typed findings, ensure at least one rescan/validation step
    actually greps for the SAME CVE id as the finding."""
    finding_cve = (primary.get("source_vuln_id") or "").strip()
    if not finding_cve.startswith("CVE-"):
        return []
    # Collect every CVE id mentioned in any test/validation/step command.
    seen: set[str] = set()
    for step in _iter_steps(pathway):
        cmd = _step_command(step) or ""
        seen.update(_CVE_ID.findall(cmd))
    for test in _iter_validation(pathway):
        cmd = _step_command(test) or ""
        seen.update(_CVE_ID.findall(cmd))
    if not seen:
        # No rescan against any CVE at all — not this validator's job to
        # flag missing rescans; the depth-guard warning covers that.
        return []
    if finding_cve not in seen:
        return [
            ValidationIssue(
                check="rescan_cve_mismatch",
                severity="error",
                message=(
                    f"finding is {finding_cve} but plan only rescans against "
                    f"{sorted(seen)[:5]}. Fix cannot be verified against the "
                    f"actual CVE."
                ),
                pathway_index=pi,
            )
        ]
    return []


def _validate_structured_markers(
    pathway: Any, pi: int, _primary: dict, _family: str
) -> list[ValidationIssue]:
    """#EDIT_FILE / #VERIFY_ABSENT blocks must parse, or SA-4 skips them.

    SA-4 parses these blocks with the same functions used here; a block that
    doesn't parse (unclosed JSON, missing field) is skipped at execution, so
    a plan whose every edit is malformed cannot change anything and is
    guaranteed to roll back after spending a fix run. That case is an error
    (plan rejected before dispatch). A malformed block alongside valid edits
    is a warning: SA-4 isolates it and the valid edits still apply.
    """
    from ..fixer.tools.edit_file import (  # noqa: PLC0415
        EDIT_FILE_MARKER,
        parse_edit_spec,
        parse_verify_absent_spec,
    )

    out: list[ValidationIssue] = []
    edits_total = edits_bad = 0
    for si, step in enumerate(_iter_steps(pathway)):
        text = _step_command(step)
        if EDIT_FILE_MARKER in text:
            edits_total += 1
            try:
                parse_edit_spec(text)
            except ValueError as e:
                edits_bad += 1
                out.append(
                    ValidationIssue(
                        check="malformed_edit_file",
                        severity="warning",
                        message=f"step {si + 1} #EDIT_FILE does not parse: {str(e)[:160]}",
                        pathway_index=pi,
                        step_index=si,
                    )
                )
        if "#VERIFY_ABSENT" in text:
            try:
                parse_verify_absent_spec(text)
            except ValueError as e:
                out.append(
                    ValidationIssue(
                        check="malformed_verify_absent",
                        severity="warning",
                        message=f"step {si + 1} #VERIFY_ABSENT does not parse: {str(e)[:160]}",
                        pathway_index=pi,
                        step_index=si,
                    )
                )
    if edits_total and edits_bad == edits_total:
        out.append(
            ValidationIssue(
                check="no_applicable_edit",
                severity="error",
                message=(
                    f"all {edits_total} #EDIT_FILE block(s) fail to parse — the plan cannot "
                    "change the file and would roll back"
                ),
                pathway_index=pi,
            )
        )
    return out


# Defects that make a plan fail before SA-4 can judge it: SA-4 skips the step,
# refuses the edit, or its code-integrity gate rolls the edit back.
_EXECUTION_DEFECTS = frozenset(
    {
        "malformed_edit_file",
        "malformed_verify_absent",
        "no_applicable_edit",
        "edit_text_not_in_file",
        "edit_text_ambiguous",
        "edit_introduces_undefined_name",
    }
)


def execution_defects(
    pathway: Any,
    ground_truth: dict[str, str] | None,
    judged_code: tuple[str, list[tuple[int, int]]] | None = None,
    package_vulns: tuple[str, str, list[tuple[str, str]]] | None = None,
    apt_available: tuple[str, dict[str, list[str]], list[str]] | None = None,
    cve_packages: tuple[str, list[str]] | None = None,
    pip_env: tuple[str, str] | None = None,
) -> list[str]:
    """Deterministic defects in a pathway that guarantee it cannot work as written.

    Checked against the current file content SA-3 planned from, so every item
    is a fact about the plan, never a judgement of the fix. `judged_code` is
    (path, line ranges) of the code SA-4's re-scan will require to change
    (this finding's lines, or every match of the rule); a plan that leaves any
    of it untouched cannot pass. `package_vulns` is (manifest path, package,
    [(vulnerability id, fixed version)]) for every open vulnerability of the
    package being fixed; a pin below a fixed version leaves that one open.
    """
    found = _validate_structured_markers(pathway, 0, {}, "")
    messages: list[str] = []
    if ground_truth:
        found += _validate_edits_against_file(pathway, 0, ground_truth)
    messages = [i.message for i in found if i.check in _EXECUTION_DEFECTS]
    if ground_truth and judged_code:
        messages += _untouched_judged_code(pathway, ground_truth, *judged_code)
    if ground_truth and package_vulns:
        messages += _pin_below_fixed_versions(pathway, ground_truth, *package_vulns)
    if ground_truth and apt_available:
        messages += _apt_pin_unavailable(pathway, ground_truth, *apt_available)
    if ground_truth and cve_packages:
        messages += _cve_packages_not_upgraded(pathway, ground_truth, *cve_packages)
    if ground_truth and pip_env:
        messages += _pip_pins_not_installable(pathway, ground_truth, *pip_env)
    return messages


# Every `name==version` pin in a pip install (Dockerfile or requirements file).
_PIP_PIN_RE = re.compile(
    r"(?<![\w.=-])([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([0-9][^\s\\;#,'\"]*)"
)


def _pypi_release_meta(name: str, version: str) -> tuple[str | None, list[str]] | None:
    """(requires_python, requires_dist) of a PyPI release, or None when it cannot be read."""
    return _PYPI_CACHE.get((name.lower(), version)) or _fetch_pypi(name, version)


_PYPI_CACHE: dict[tuple[str, str], tuple[str | None, list[str]]] = {}


def _fetch_pypi(name: str, version: str) -> tuple[str | None, list[str]] | None:
    try:
        import httpx  # noqa: PLC0415

        r = httpx.get(f"https://pypi.org/pypi/{name}/{version}/json", timeout=6.0)
        if r.status_code != 200:
            return None
        info = (r.json() or {}).get("info") or {}
    except Exception:  # noqa: BLE001 — no index, no judgement
        return None
    meta = (info.get("requires_python") or None, list(info.get("requires_dist") or []))
    _PYPI_CACHE[(name.lower(), version)] = meta
    return meta


def _pip_pins_not_installable(
    pathway: Any, ground_truth: dict[str, str], path: str, python_version: str, fetch=None
) -> list[str]:
    """Pins the plan adds that pip cannot install in this image, from the index's metadata.

    For each new `name==version`: the release's Requires-Python must admit
    the image's Python (skipped when the plan changes the base image), and
    each dependency it requires must be satisfiable by the file's other
    exact pins. Anything that cannot be read is not judged.
    """
    from packaging.requirements import InvalidRequirement, Requirement  # noqa: PLC0415
    from packaging.specifiers import InvalidSpecifier, SpecifierSet  # noqa: PLC0415
    from packaging.version import InvalidVersion, Version  # noqa: PLC0415

    fetch = fetch or _pypi_release_meta
    before = ground_truth.get(path)
    if before is None:
        return []
    after = _replay_edits(pathway, ground_truth)[path]
    if after == before:
        return []
    old = {(_normalize_pkg(n), v) for n, v in _PIP_PIN_RE.findall(before)}
    pins = {_normalize_pkg(n): v for n, v in _PIP_PIN_RE.findall(after)}
    new = [(n, v) for n, v in _PIP_PIN_RE.findall(after) if (_normalize_pkg(n), v) not in old]
    from_changed = _FROM_RE.findall(after) != _FROM_RE.findall(before)
    try:
        py = Version(python_version)
    except InvalidVersion:
        return []
    env = {"python_version": f"{py.major}.{py.minor}", "python_full_version": str(py), "extra": ""}
    out: list[str] = []
    for name, version in new:
        meta = fetch(name, version)
        if not meta:
            continue
        requires_python, requires_dist = meta
        if requires_python and not from_changed:
            try:
                if not SpecifierSet(requires_python).contains(py, prereleases=True):
                    out.append(
                        f"the plan pins {name}=={version} in {path}, but that release requires "
                        f"Python {requires_python} and the image runs Python {python_version}: pip "
                        "cannot install it. If this is the release that fixes the CVE (a lower one "
                        "would not), keep it and move the base image: change FROM to a tag of the "
                        f"same image with a Python that satisfies {requires_python} (keep its "
                        "variant, e.g. -slim), and raise the other pins its dependencies require"
                    )
                    continue
            except InvalidSpecifier:
                pass
        for raw in requires_dist:
            try:
                req = Requirement(raw)
            except InvalidRequirement:
                continue
            if req.marker is not None:
                try:
                    if not req.marker.evaluate(env):
                        continue
                except Exception:  # noqa: BLE001, S112 — unreadable marker: not judged
                    continue
            pinned = pins.get(_normalize_pkg(req.name))
            if not pinned or not str(req.specifier):
                continue
            try:
                ok = req.specifier.contains(Version(pinned), prereleases=True)
            except InvalidVersion:
                continue
            if not ok:
                out.append(
                    f"the plan pins {name}=={version} in {path}, which requires "
                    f"{req.name}{req.specifier}, but the file pins {req.name}=={pinned}: pip "
                    f"cannot resolve them. Raise {req.name} as well, to a version that fits"
                )
    return out


_FROM_RE = re.compile(r"(?im)^\s*FROM\s+\S+")


def _cve_packages_not_upgraded(
    pathway: Any, ground_truth: dict[str, str], path: str, packages: list[str]
) -> list[str]:
    """The CVE's packages in the image that the plan's Dockerfile change leaves alone.

    SA-4 judges the CVE across the whole image, so every package that carries
    it must be upgraded. A plan that changes the base image (a FROM line) is
    not judged here: a new base can replace them all. Otherwise each package
    must be named in a line the plan adds or changes; one left out is still
    installed at the vulnerable version.
    """
    before = ground_truth.get(path)
    if before is None or not packages:
        return []
    after = _replay_edits(pathway, ground_truth)[path]
    if after == before or _FROM_RE.findall(after) != _FROM_RE.findall(before):
        return []
    old_lines = set(before.splitlines())
    changed = "\n".join(ln for ln in after.splitlines() if ln not in old_lines)

    def _named(pkg: str) -> bool:
        # Package names compare case-insensitively with -_. equivalent (pip
        # reports `Flask`, the Dockerfile says `flask`); OS names are lowercase.
        body = "[-_.]".join(re.escape(part) for part in re.split(r"[-_.]+", pkg))
        return bool(re.search(rf"(?<![\w.+-]){body}(?![\w+-])", changed, re.IGNORECASE))

    missing = [p for p in packages if not _named(p)]
    if not missing:
        return []
    return [
        f"the plan's Dockerfile change in {path} does not upgrade {', '.join(missing)}. "
        f"Every package carrying this CVE in the image: {', '.join(packages)}. SA-4 judges "
        "the CVE across the whole image, so each must be upgraded (for an inherited package, "
        "name it in the added upgrade line)"
    ]


# An apt pin in a Dockerfile: `name=version` (apt uses a single '=').
_APT_PIN_RE = re.compile(r"(?<![\w.=+-])([a-z0-9][a-z0-9.+-]*)=([0-9][\w.:~+-]*)")


def _apt_pin_unavailable(
    pathway: Any,
    ground_truth: dict[str, str],
    path: str,
    available: dict[str, list[str]],
    archive: list[str] | None = None,
) -> list[str]:
    """One defect per apt pin the plan adds that the image's repositories do not offer.

    `available` is what the image's own apt reports now, per package. Only
    pins the plan adds or changes are checked, and only for packages listed
    there; an unlisted package or version source is not judged.
    """
    before = ground_truth.get(path)
    if before is None or not available:
        return []
    after = _replay_edits(pathway, ground_truth)[path]
    old_pins = set(_APT_PIN_RE.findall(before))
    out: list[str] = []
    if archive and after != before:
        # The configured sources are gone: an added apt run fails unless it
        # uses the archive, or the base image moved to a supported release.
        added = "\n".join(ln for ln in after.splitlines() if ln not in set(before.splitlines()))
        hosts = {
            ln.split()[1].split("/")[2] for ln in archive if len(ln.split()) > 1 and "//" in ln
        }
        uses_apt = re.search(r"\bapt(-get)?\s+(-\S+\s+)*(update|install|upgrade)\b", added)
        from_changed = _FROM_RE.findall(after) != _FROM_RE.findall(before)
        replaces = re.search(r"(?<!>)>\s*/etc/apt/sources\.list(?![.\w/])", added) or (
            "Dir::Etc::sourcelist" in added
        )
        if uses_apt and not from_changed and not any(h in added for h in hosts):
            out.append(
                f"the plan's Dockerfile change in {path} runs apt against the image's configured "
                "sources, which no longer exist (an end-of-life release): apt-get update will "
                f"fail. Replace the sources with the release's archive ({' | '.join(archive)}) "
                "and pass -o Acquire::Check-Valid-Until=false, or move the base image to a "
                "supported release"
            )
        elif uses_apt and not from_changed and not replaces:
            out.append(
                f"the plan's Dockerfile change in {path} adds the archive sources but keeps the "
                "image's dead ones in /etc/apt/sources.list: apt-get update fails while any "
                "configured source is gone. Overwrite /etc/apt/sources.list with the archive "
                "lines (`> /etc/apt/sources.list`) instead of adding a list next to it"
            )
    for name, version in dict.fromkeys(_APT_PIN_RE.findall(after)):
        offered = available.get(name)
        if not offered or (name, version) in old_pins or version in offered:
            continue
        out.append(
            f"the plan pins {name}={version} in {path}, but the image's apt repositories "
            f"offer {name} only as {', '.join(offered[:5])}; apt-get will fail with "
            f"'version not found'. Pin an offered version >= fixed_version, or remove the "
            f"pin so apt installs the newest offered build"
        )
    return out


# Files whose `name==version` pins are PEP 440 versions: Python manifests,
# and a Dockerfile's `pip install name==version` (the caller passes a
# package's vulnerabilities only for pip packages, so apt's `name=version`
# pins are never compared). Other ecosystems order versions differently
# (semver pre-releases, Maven qualifiers), so they are not checked rather
# than checked wrongly.
_PEP440_MANIFEST = re.compile(
    r"(^|/)(requirements[^/]*\.txt|constraints[^/]*\.txt|Dockerfile[^/]*|[^/]+\.dockerfile)$"
)


def _normalize_pkg(name: str) -> str:
    """PEP 503 name normalisation: case-insensitive, runs of -_. are equivalent."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _exact_pins(text: str, package: str) -> list[str]:
    """Versions pinned with == / === for `package` in a requirements file."""
    want = _normalize_pkg(package)
    out: list[str] = []
    for line in text.splitlines():
        m = re.match(
            r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([^\s;#,]+)", line
        )
        if m and _normalize_pkg(m.group(1)) == want:
            out.append(m.group(2))
    return out


def _pin_below_fixed_versions(
    pathway: Any,
    ground_truth: dict[str, str],
    path: str,
    package: str,
    vulns: list[tuple[str, str]],
) -> list[str]:
    """One defect per open vulnerability the plan's new pin is certainly still affected by.

    Only exact pins in Python requirements files, and only when the pin is
    below EVERY fixed version listed for the vulnerability (a list such as
    '2.2.5, 2.3.2' names one fix per release line; being at or above one of
    them is not judged here). Anything unparseable is skipped, not flagged.
    """
    before = ground_truth.get(path)
    if before is None or not _PEP440_MANIFEST.search(path):
        return []
    try:
        from packaging.version import InvalidVersion, Version  # noqa: PLC0415
    except ImportError:
        return []
    after = _replay_edits(pathway, ground_truth)[path]
    new_pins = _exact_pins(after, package)
    if after == before or len(new_pins) != 1 or new_pins == _exact_pins(before, package):
        return []  # the plan does not change this package's pin
    try:
        pinned = Version(new_pins[0])
    except InvalidVersion:
        return []
    out: list[str] = []
    for vuln_id, fixed in vulns:
        try:
            fixes = [Version(v.strip()) for v in (fixed or "").split(",") if v.strip()]
        except InvalidVersion:
            continue
        if fixes and all(pinned < f for f in fixes):
            out.append(
                f"the plan pins {package}=={new_pins[0]} in {path}, below the fixed version "
                f"of {vuln_id} ({fixed}), so the re-scan will still report {vuln_id}. "
                f"Open vulnerabilities of {package} in this manifest: "
                + "; ".join(f"{i} fixed in {f}" for i, f in vulns if f)
            )
    return out


def _replay_edits(pathway: Any, ground_truth: dict[str, str]) -> dict[str, str]:
    """File contents after the pathway's applicable #EDIT_FILE steps, applied as SA-4 does."""
    from ..fixer.tools.edit_file import EDIT_FILE_MARKER, apply_edit, parse_edit_spec  # noqa: PLC0415

    current = dict(ground_truth)
    for step in _iter_steps(pathway):
        text = _step_command(step)
        if EDIT_FILE_MARKER not in text:
            continue
        try:
            spec = parse_edit_spec(text)
        except ValueError:
            continue
        path = spec["path"]
        if path in current:
            after = apply_edit(current[path], spec["old_text"], spec["new_text"])
            if after is not None:
                current[path] = after
    return current


def edit_step_count(pathway: Any) -> int:
    """How many steps attempt an #EDIT_FILE, whether or not they would apply."""
    from ..fixer.tools.edit_file import EDIT_FILE_MARKER  # noqa: PLC0415

    return sum(1 for step in _iter_steps(pathway) if EDIT_FILE_MARKER in _step_command(step))


def applicable_edit_count(pathway: Any, ground_truth: dict[str, str] | None) -> int:
    """How many #EDIT_FILE steps would actually change a file, replayed in order."""
    from ..fixer.tools.edit_file import EDIT_FILE_MARKER, apply_edit, parse_edit_spec  # noqa: PLC0415

    current = dict(ground_truth or {})
    n = 0
    for step in _iter_steps(pathway):
        text = _step_command(step)
        if EDIT_FILE_MARKER not in text:
            continue
        try:
            spec = parse_edit_spec(text)
        except ValueError:
            continue
        path = spec["path"]
        if path not in current:
            n += 1  # no content to check against: counts as an edit SA-4 will try
            continue
        after = apply_edit(current[path], spec["old_text"], spec["new_text"])
        if after is not None and after != current[path]:
            current[path] = after
            n += 1
    return n


def _norm_lines(text: str) -> list[str]:
    """Lines with whitespace collapsed, the normalisation SA-4's code fingerprint uses."""
    return [" ".join(ln.split()) for ln in text.splitlines()]


def _count_runs(lines: list[str], run: list[str]) -> int:
    """Occurrences of `run` as consecutive whole lines in `lines`."""
    k = len(run)
    return sum(1 for i in range(len(lines) - k + 1) if lines[i : i + k] == run)


def _untouched_judged_code(
    pathway: Any, ground_truth: dict[str, str], path: str, ranges: list[tuple[int, int]]
) -> list[str]:
    """One defect per judged range whose code is still in the file after the plan.

    Compared as whole lines, so `eval(x)` rewritten as `ast.literal_eval(x)`
    counts as changed. Any remaining copy counts as unchanged: SA-4 matches
    the finding by its code, and an identical line elsewhere is the same code.
    """
    before = ground_truth.get(path)
    if before is None or not ranges:
        return []
    before_lines = _norm_lines(before)
    after_lines = _norm_lines(_replay_edits(pathway, ground_truth)[path])
    out: list[str] = []
    for a, b in ranges:
        run = before_lines[a - 1 : b]
        if not run or not any(run) or _count_runs(before_lines, run) == 0:
            continue  # the lines are not valid here: require nothing
        if _count_runs(after_lines, run) > 0:
            where = f"line {a}" if a == b else f"lines {a}-{b}"
            # The file's own text, untruncated: the planner copies it as the
            # edit's search text, so a cut-off line would not match the file.
            code = "\n".join(before.splitlines()[a - 1 : b])
            if len(code) > _JUDGED_CODE_MAX_CHARS:
                code = (
                    code[:_JUDGED_CODE_MAX_CHARS] + "\n[... cut here; read the file for the rest]"
                )
            out.append(
                f"the plan leaves the code SA-4's re-scan judges unchanged in {path}: "
                f"{where}:\n{code}\n"
                "(it must change: add or extend an #EDIT_FILE step for it; if it is not "
                "next to the lines another step edits, give it its own step)"
            )
    return out


# Long enough for any realistic judged range; only guards against runaway prompts.
_JUDGED_CODE_MAX_CHARS = 2000


def edit_target_paths(pkg: Any) -> set[str]:
    """Absolute paths that #EDIT_FILE / #VERIFY_ABSENT blocks in the package touch."""
    from ..fixer.tools.edit_file import (  # noqa: PLC0415
        EDIT_FILE_MARKER,
        parse_edit_spec,
        parse_verify_absent_spec,
    )

    paths: set[str] = set()
    for pathway in _iter_pathways(pkg):
        for step in _iter_steps(pathway):
            text = _step_command(step)
            try:
                if EDIT_FILE_MARKER in text:
                    paths.add(parse_edit_spec(text)["path"])
                elif "#VERIFY_ABSENT" in text:
                    paths.add(parse_verify_absent_spec(text)["path"])
            except (ValueError, KeyError, TypeError):
                continue
    return paths


def _search_mismatch_hint(current: str, original: str, old_text: str) -> str:
    """Where an edit's search text stops matching the file, like a compiler error.

    `current` is the file after the plan's earlier edits; `original` is the
    file before the plan. Lines are compared whitespace-insensitively only to
    locate the spot; the edit itself still needs the exact text.
    """

    def clip(s: str) -> str:
        return repr(s if len(s) <= 200 else s[:200] + "…")

    if old_text in original:
        return (
            "; this text is in the file before the plan, but an earlier step of this "
            "plan already changes it"
        )
    want = old_text.splitlines()
    have = current.splitlines()
    norm = [" ".join(ln.split()) for ln in have]
    norm_want = [" ".join(ln.split()) for ln in want]
    if not want:
        return ""
    best_start, best_len = -1, 0
    for i in range(len(have)):
        k = 0
        while k < len(want) and i + k < len(have) and norm[i + k] == norm_want[k]:
            k += 1
        if k > best_len:
            best_start, best_len = i, k
    if best_len == 0:
        return f"; its first line {clip(want[0])} matches no line of the file"
    a, b = best_start + 1, best_start + best_len
    where = f"line {a}" if a == b else f"lines {a}-{b}"
    if best_len == len(want):
        return (
            f"; it matches file {where} only when whitespace is ignored — copy the "
            "file's exact spacing and indentation"
        )
    nxt = best_start + best_len
    file_line = f"file line {nxt + 1} is {clip(have[nxt])}" if nxt < len(have) else "the file ends"
    return (
        f"; its first {best_len} line(s) match file {where}, then its line "
        f"{best_len + 1} is {clip(want[best_len])} but {file_line}"
    )


def _validate_edits_against_file(
    pathway: Any, pi: int, ground_truth: dict[str, str]
) -> list[ValidationIssue]:
    """Check each structured edit against the file it targets, in step order.

    SA-4 applies an #EDIT_FILE only when its old_text occurs exactly once in
    the file at that moment, so the edits are replayed on a copy of the
    current content. Findings are warnings, not errors: an old_text that is
    already gone usually means the code was changed since the scan, which
    SA-4's baseline re-scan reports as already remediated.
    """
    from ..fixer.tools.edit_file import (  # noqa: PLC0415
        EDIT_FILE_MARKER,
        apply_edit,
        parse_edit_spec,
        parse_verify_absent_spec,
    )

    current = dict(ground_truth)
    out: list[ValidationIssue] = []
    for si, step in enumerate(_iter_steps(pathway)):
        text = _step_command(step)
        if EDIT_FILE_MARKER in text:
            try:
                spec = parse_edit_spec(text)
            except ValueError:
                continue  # reported by _validate_structured_markers
            path = spec["path"]
            if path not in current:
                continue
            count = current[path].count(spec["old_text"])
            applied = apply_edit(current[path], spec["old_text"], spec["new_text"])
            if applied is not None:
                # Exact, or matched ignoring indentation the way SA-4 applies it.
                current[path] = applied
                continue
            problem = (
                "is not in the file (the edit would change nothing)"
                + _search_mismatch_hint(current[path], ground_truth[path], spec["old_text"])
                if count == 0
                else f"occurs {count} times (the edit would be refused as ambiguous)"
            )
            out.append(
                ValidationIssue(
                    check="edit_text_not_in_file" if count == 0 else "edit_text_ambiguous",
                    severity="warning",
                    message=f"step {si + 1} #EDIT_FILE old_text {problem}: {path}",
                    pathway_index=pi,
                    step_index=si,
                )
            )
        elif "#VERIFY_ABSENT" in text:
            try:
                spec = parse_verify_absent_spec(text)
            except ValueError:
                continue
            path = spec["path"]
            if path in ground_truth and spec["pattern"] not in ground_truth[path]:
                out.append(
                    ValidationIssue(
                        check="verify_absent_proves_nothing",
                        severity="warning",
                        message=(
                            f"step {si + 1} #VERIFY_ABSENT pattern is not in the file even "
                            f"before the edit, so the check passes whatever happens: {path}"
                        ),
                        pathway_index=pi,
                        step_index=si,
                    )
                )
    # The same check SA-4's post-edit code-integrity gate runs (Python only):
    # an edit whose new code uses a name the file never imports or defines is
    # rolled back after the run, so say so before it is spent.
    from ..fixer.strategies.code_integrity import applies_to, new_undefined_names  # noqa: PLC0415

    for path, after in current.items():
        if after == ground_truth[path] or not applies_to(path):
            continue
        names = new_undefined_names(ground_truth[path], after)
        if names:
            out.append(
                ValidationIssue(
                    check="edit_introduces_undefined_name",
                    severity="warning",
                    message=(
                        f"after the planned edits {path} uses {', '.join(names[:10])} without "
                        "importing or defining it; SA-4's code-integrity gate will roll this back"
                    ),
                    pathway_index=pi,
                )
            )
    return out


_VALIDATORS = (
    _validate_no_op_sed,
    _validate_wrong_tool_for_family,
    _validate_masked_failure,
    _validate_rescan_cve_match,
    _validate_structured_markers,
)


# =============================================================================
# Duck-typed accessors — handle both Pydantic model and dict shape
# =============================================================================
def _iter_pathways(pkg: Any):
    pws = getattr(pkg, "pathways", None)
    if pws is None and isinstance(pkg, dict):
        pws = pkg.get("pathways")
    return pws or []


def _iter_steps(pathway: Any):
    steps = getattr(pathway, "remediation_steps", None)
    if steps is None and isinstance(pathway, dict):
        steps = pathway.get("remediation_steps")
    return steps or []


def _iter_validation(pathway: Any):
    tests = getattr(pathway, "validation_tests", None)
    if tests is None and isinstance(pathway, dict):
        tests = pathway.get("validation_tests") or pathway.get("test_scripts")
    return tests or []


def _step_command(step: Any) -> str:
    """Return the shell command for a step — schemas vary in field name."""
    for key in ("command", "code", "step", "action"):
        val = getattr(step, key, None)
        if val is None and isinstance(step, dict):
            val = step.get(key)
        if isinstance(val, str) and val.strip():
            return val
    return ""


def _step_kind(step: Any) -> str:
    """Return a category / description string used for allowlisting checks."""
    for key in ("step_type", "type", "description", "kind"):
        val = getattr(step, key, None)
        if val is None and isinstance(step, dict):
            val = step.get(key)
        if isinstance(val, str):
            return val
    return ""
