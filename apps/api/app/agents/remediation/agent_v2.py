"""Sub-Agent 3 v2.0 — Agentic Remediation Researcher.

Given ONE finding, this agent:
  1. Loads prompt v2.0 from prompt_db (ReAct instructions + output schema)
  2. Binds `web_search` + `url_fetch` as tools the LLM can call
  3. Iterates: LLM reasons → calls a tool → observes → repeats
  4. When LLM stops calling tools, tries to parse its final message as JSON
  5. If parse fails, does a structured-output synthesis pass as backup
  6. Returns LLMRemediationOutput (Pydantic-validated) OR None

None means the caller should fall back to the hybrid pattern-based planner.
Failure modes that return None:
  - Budget cap reached (call count OR $ cap)
  - LLM couldn't produce valid JSON after synthesis retry
  - Any unhandled tool error
  - Max iterations exhausted without a final answer

Public API:
  run_agentic_planner(issue, asset, family, run_id, emit_fn, ...) -> LLMRemediationOutput | None
"""

from __future__ import annotations

import json
import re
import shlex
import threading
from typing import Any

from langchain_core.messages import (
    AIMessage,
    HumanMessage,
    SystemMessage,
    ToolMessage,
)
from langchain_core.tools import tool as langchain_tool

from ...models import LLMRemediationOutput
from ..llm import get_chat_llm
from ..fixer.strategies import rescan_builder
from .classifier import is_language_package_type, is_pep440_package_type
from .tools.budget import AgentBudget
from .tools.url_fetch import fetch_url
from .tools.web_search import web_search
from .verifier import (
    _MIN_STEPS_BY_FAMILY,
    VerificationReport,
    _extract_commands,
    scan_placeholder_flags,
    verify_output,
)


# Return type: (output, verification_report). None means agent failed → fallback.
AgentResult = tuple[LLMRemediationOutput, VerificationReport] | None


# =============================================================================
# Enterprise floor — the agent CANNOT synthesize until it has done at least
# this many url_fetch calls against distinct authoritative sources for the
# given family. Prevents "2-step packages after 2 fetches" pathological cases.
# Kept in sync with the per-family depth minimums in verifier.py.
# =============================================================================
_MIN_FETCHES_BY_FAMILY = {
    "public_exposure": 3,
    "network_exposure": 3,
    "injection": 3,
    "vulnerable_dependency": 4,
    "os_vulnerability": 3,
}

# How many total tool calls we reserve for the depth-retry + verifier pass.
# When budget drops below this, we let the LLM synthesize with what it has
# rather than forcing more research it doesn't have budget for.
_RESERVE_CALLS_FOR_VERIFICATION = 5


# =============================================================================
# Prompt loading
# =============================================================================


def _target_lines_note(source: str, issue: dict) -> str | None:
    """Where this finding is (semgrep / serverless). Information only, no edit rule.

    One rule can match several lines in a file and each match is its own
    finding; SA-4 judges this finding by the code at these lines. None for
    other scanners or when the scanner reported no line range.
    """
    if not rescan_builder.supports_fingerprints(source or ""):
        return None
    rng = issue.get("file_line_range") if isinstance(issue, dict) else None
    if not (
        isinstance(rng, (list, tuple)) and len(rng) == 2 and all(isinstance(v, int) for v in rng)
    ):
        return None
    a, b = rng
    where = f"line {a}" if a == b else f"lines {a}-{b}"
    return (
        f"The scanner reported this finding at {where} of {issue.get('file_path') or 'the file'}. "
        f"Other matches of the same rule in this file are separate findings. SA-4 judges "
        f"this fix by whether the code at {where} still matches the rule."
    )


def _fix_target_instance(source: str) -> str | None:
    """The instance SA-4 will fix this source's findings on (registry override aware).

    Every planning-time read of the target (ground-truth file, judging scope,
    live package list) uses this, so SA-3 sees the box SA-4 will change.
    """
    try:
        from ..fixer.config import load_config_from_settings  # noqa: PLC0415
        from ..fixer.orchestrator import _resolve_target_instance_id  # noqa: PLC0415

        return _resolve_target_instance_id(load_config_from_settings(), source) or None
    except Exception:  # noqa: BLE001
        return None


def _judging_scope(sb_pub, issue: dict) -> tuple[str, list[tuple[int, int]]] | None:
    """How SA-4 will judge this semgrep-family finding, decided the way SA-4 decides it.

    Returns ("finding", ranges) when SA-4 can identify this finding's own code:
    ranges is empty when it does so by fingerprint (reported lines may not be
    valid on the target) and holds the current matches when the target file is
    proven to be in the state the scanner saw. ("whole_rule", ranges) when it
    cannot and every current
    match of the rule in the file must go, or None when unknown. Read-only:
    the same semgrep run SA-4's baseline does, on the fix target.
    """
    source = issue.get("source") or ""
    rule = issue.get("source_vuln_id") or ""
    if not (rescan_builder.supports_fingerprints(source) and rule and issue.get("file_path")):
        return None
    # A package covering several findings of this rule in this file is judged
    # on the whole rule (fixer base._pin_baseline_instance does the same).
    batched = len(issue.get("_batch_covered_ids") or []) > 1
    scan_ctx = None
    try:
        from ..fixer.config import load_config_from_settings  # noqa: PLC0415
        from ..fixer.finding_identity import IDENTITY_CACHE, load_scan_context  # noqa: PLC0415
        from ..fixer.orchestrator import _load_raw_finding, _scan_fingerprint  # noqa: PLC0415
        from ..fixer.tools.remote_exec import RemoteExecutor  # noqa: PLC0415

        raw_id = issue.get("raw_finding_id")
        if not batched:
            if _scan_fingerprint(_load_raw_finding(sb_pub, raw_id)):
                return "finding", []
            scan_ctx = load_scan_context(sb_pub, raw_id, source, rule)
            if scan_ctx and IDENTITY_CACHE.lookup(scan_ctx.key, scan_ctx.line):
                return "finding", []
        plan = rescan_builder.build(
            source=source, source_vuln_id=rule, file_path=issue["file_path"]
        )
        cfg = load_config_from_settings()
        instance = _fix_target_instance(source)
        if not instance:
            return None
        r = RemoteExecutor(instance, region=cfg.aws_region, config=cfg).run_command(
            plan.command, timeout_s=cfg.rescan_timeout_s
        )
    except Exception:  # noqa: BLE001
        return None
    verdict = plan.parser(r.stdout or "", r.stderr or "", r.exit_code)
    if verdict.scanner_error:
        return None
    ranges = rescan_builder.semgrep_rule_ranges(r.stdout or "", rule)
    if ranges is None:
        return None
    if batched:
        return "batch", sorted(ranges)
    starts = [a for a, _b in ranges]
    if (
        scan_ctx
        and len(starts) == len(set(starts))
        and sorted(starts) == sorted(set(scan_ctx.scan_lines))
    ):
        # Proven to be in the scanned state, so the reported lines are valid
        # here; the current matches are returned as that evidence.
        return "finding", sorted(ranges)
    return "whole_rule", sorted(ranges)


def _locate_by_fingerprint(sb_pub, issue: dict, file_text: str | None) -> tuple[int, int] | None:
    """Where this finding's code is in the fix target's file, found by its scan fingerprint.

    The scan stamps a fingerprint of the matched lines; the same lines are
    searched for in the current file (the ground truth SA-3 plans from), so
    line shifts do not matter. None when there is no fingerprint, or the code
    is not found exactly once (then nothing is claimed about its location).
    """
    if not file_text:
        return None
    try:
        from ..fixer.orchestrator import _load_raw_finding, _scan_fingerprint  # noqa: PLC0415

        raw = _load_raw_finding(sb_pub, issue.get("raw_finding_id")) or {}
    except Exception:  # noqa: BLE001
        return None
    fp = _scan_fingerprint(raw)
    start, end = raw.get("start_line"), raw.get("end_line")
    if not fp or not isinstance(start, int) or not isinstance(end, int) or end < start:
        return None
    span = end - start + 1
    lines = file_text.splitlines()
    hits = [
        a
        for a in range(1, len(lines) - span + 2)
        if rescan_builder.code_fingerprint(lines[a - 1 : a - 1 + span]) == fp
    ]
    return (hits[0], hits[0] + span - 1) if len(hits) == 1 else None


def _judged_code_for(
    scope: tuple[str, list[tuple[int, int]]] | None, issue: dict
) -> tuple[str, list[tuple[int, int]]] | None:
    """(path, line ranges) of the code SA-4's re-scan will require to change, or None.

    Per finding: the finding's reported lines. Whole rule: every current match.
    None when the scope is unknown, so nothing is required that SA-4 would not.
    """
    path = issue.get("file_path")
    if scope is None or not isinstance(path, str):
        return None
    mode, ranges = scope
    if mode in ("whole_rule", "batch", "located"):
        return (path, list(ranges)) if ranges else None
    if not ranges:
        return None  # identified by fingerprint: the reported lines may not apply here
    rng = issue.get("file_line_range")
    if (
        isinstance(rng, (list, tuple))
        and len(rng) == 2
        and all(isinstance(v, int) and v > 0 for v in rng)
        and rng[0] <= rng[1]
    ):
        return path, [(rng[0], rng[1])]
    return None


def _judging_scope_note(
    scope: tuple[str, list[tuple[int, int]]] | None, issue: dict, file_text: str | None
) -> str | None:
    """Tell SA-3 the scope SA-4 will judge, so the plan fixes what will be checked."""
    if scope is None:
        base = _target_lines_note(issue.get("source") or "", issue)
        caveat = (
            "SA-4 could not be asked in advance how it will judge this finding. If the file on "
            "the fix target differs from what the scanner saw, SA-4 judges the whole rule in "
            "the file, and every match must be gone."
        )
        return f"{base} {caveat}" if base else caveat
    mode, ranges = scope
    if mode == "finding" and not ranges:
        # Identified by its code fingerprint, but that code was not found
        # exactly once in the file SA-3 sees: the reported lines may have moved.
        base = _target_lines_note(issue.get("source") or "", issue)
        reported = base.split(". ")[0] + "." if base else ""
        return (
            f"{reported} SA-4 identifies this finding by its code, not by line number, and "
            "the file may have changed since the scan, so those lines may have moved. Fix the "
            "match of this rule whose code is this finding's; other matches are separate "
            "findings."
        ).strip()
    if mode == "finding":
        return _target_lines_note(issue.get("source") or "", issue)
    if mode == "located" and ranges:
        (a, b) = ranges[0]
        where = f"line {a}" if a == b else f"lines {a}-{b}"
        lines = file_text.splitlines() if file_text else []
        code = "\n".join(lines[a - 1 : b])
        return (
            f"SA-4 identifies this finding by its code (the scan's fingerprint of the matched "
            f"lines). On the fix target that code is at {where} of "
            f"{issue.get('file_path') or 'the file'}:\n{code}\n"
            f"Other matches of the same rule in this file are separate findings with their own "
            f"packages, fixed separately: do not edit their lines (a SEARCH text that includes "
            f"them stops matching once their package has run). This package must change these "
            f"lines; SA-4 passes it when this code no longer matches the rule."
        )
    rule = issue.get("source_vuln_id") or "the rule"
    path = issue.get("file_path") or "the file"
    if not ranges:
        return (
            f"Rule {rule!r} no longer matches {path} on the fix target. SA-4 will report the "
            "finding as already remediated without editing; plan the fix as normal."
        )
    lines = file_text.splitlines() if file_text else []
    shown = []
    for a, b in ranges:
        where = f"line {a}" if a == b else f"lines {a}-{b}"
        code = " / ".join(x.strip() for x in lines[a - 1 : b]) if lines else ""
        shown.append(f"  - {where}: {code[:200]}" if code else f"  - {where}")
    why = (
        f"This package covers every finding of {rule!r} in {path} (see batch_task_list)"
        if mode == "batch"
        else (
            f"The file on the fix target differs from what the scanner saw, so SA-4 cannot "
            f"tell which match of {rule!r} is this finding"
        )
    )
    return (
        f"{why}. SA-4 will judge the WHOLE rule in {path}: the "
        f"fix passes only if every one of these {len(ranges)} current match(es) is gone:\n"
        + "\n".join(shown)
        + "\nFix all of them in this plan (one #EDIT_FILE each, plus any import they need)."
    )


_CODE_BATCH_GUIDANCE = (
    "BATCH MODE — when the payload contains `additional_findings`, this package covers "
    "EVERY finding of one rule in one file (see `batch_task_list`). SA-4 judges it on the "
    "whole rule: the fix passes only if no match of the rule remains in the file, so each "
    "finding must be fixed.\n\n"
    "Structure:\n"
    "  Step 1: Backup the file ONCE (cp file file.bak-<timestamp>)\n"
    "  Then: one #EDIT_FILE per finding. The executor applies them in order against the "
    "accumulating file, so each SEARCH text must match the file after the earlier edits. "
    "A SEARCH text is one run of adjacent lines; findings on lines that are not next to "
    "each other get their own #EDIT_FILE. Two findings on the same line: one #EDIT_FILE "
    "that fixes both. Add any import the new code needs once.\n"
    "  Then: one #VERIFY_ABSENT per finding's vulnerable text.\n"
    "  Last: the syntax_check ONCE (if there is one).\n"
    "Copy every SEARCH text verbatim from the ground-truth file.\n\n"
    "VALIDATION: emit one validation_test with rescan_command and is_rescan=true. SA-4 "
    "runs the authoritative re-scan itself; never pipe it to grep or append `|| true`."
)


def _authoritative_rescan_note(target: str, *, whole_rule: bool = False) -> str:
    """Re-scan guidance for scanners SA-4 judges itself (semgrep, serverless, trivy-fs).

    SA-4 rebuilds the re-scan from the finding and judges it fail-closed
    (fixer/strategies/rescan_builder.py), so the plan's re-scan is a record
    of intent, not the judge. This keeps SA-3 from teaching the masked
    `| grep -c ... || true` shape, which hid scanner crashes as passes.
    """
    scope = (
        f"Here SA-4 judges the WHOLE rule in this file: every match of this {target} must be "
        f"gone, including matches recorded as other findings (see target_lines). Findings of "
        f"other rules may still fire and do not block the fix."
        if whole_rule
        else "Other findings may still fire and do not block the fix."
    )
    return (
        f"SA-4 runs the authoritative re-scan itself: it rebuilds this command from the "
        f"finding (real rule file, the edited file, JSON output) and passes only when the "
        f"specific {target} that fired no longer appears on that target. {scope} "
        f"Emit exactly one validation_test whose "
        f"command is rescan_command verbatim, with expected='0 matches of <{target}>'. "
        f"Never pipe it to grep and never append `|| true`: both hide a crashed scanner "
        f"as a pass.\n\n"
        f"For any other absence check, use #VERIFY_ABSENT, or `! grep -qF '<literal>' <file>`. "
        f"A bare `grep '<literal>' <file>` exits 1 when the literal is gone, which is the "
        f"success case, so it reports a correct fix as failed. Use grep -F for literals: "
        f"brackets, dots and parentheses are regex syntax otherwise."
    )


# =============================================================================
# Container-image findings (trivy-image / grype-image / snyk-container)
# =============================================================================
# Facts copied from the scanner's own record of the finding. Field names are
# Trivy's; other image scanners fall back to the issue's package block.
# Trivy's JSON names and the scan server's normalized snake_case names.
_IMAGE_FACT_KEYS = {
    "PkgName": "package",
    "pkg_name": "package",
    "InstalledVersion": "installed_version",
    "installed_version": "installed_version",
    "FixedVersion": "fixed_version",
    "fixed_version": "fixed_version",
    "Status": "fix_status",
    "status": "fix_status",
    # Trivy's package class (debian, ubuntu, python-pkg, jar, ...): an OS
    # package and a language package in the same image are fixed differently.
    "Type": "package_type",
    "type": "package_type",
    "VendorIDs": "vendor_advisories",
    "Target": "scan_target",
    "target": "scan_target",
}


def _scanner_finding_facts(sb_pub, issue: dict) -> dict | None:
    """What the scanner recorded about a package finding: package, installed and fixed version.

    Used for container-image and dependency-manifest findings.

    Read from the raw finding (read-only). None when there is nothing to report.
    """
    facts: dict[str, Any] = {}
    raw_id = issue.get("raw_finding_id") if isinstance(issue, dict) else None
    if raw_id is not None and sb_pub is not None:
        try:
            rows = (
                sb_pub.table("raw_findings").select("raw").eq("id", raw_id).limit(1).execute().data
                or []
            )
            raw = (rows[0] or {}).get("raw") if rows else None
        except Exception:  # noqa: BLE001
            raw = None
        if isinstance(raw, dict):
            for src, dst in _IMAGE_FACT_KEYS.items():
                if raw.get(src) and dst not in facts:
                    facts[dst] = raw[src]
    pkg = issue.get("package") if isinstance(issue, dict) else None
    if isinstance(pkg, dict):
        facts.setdefault("package", pkg.get("name"))
        facts.setdefault("installed_version", pkg.get("version"))
    facts = {k: v for k, v in facts.items() if v}
    return facts or None


# One trivy image scan at a time per image on the fix target: SA-3 plans
# findings in parallel, and concurrent scans contend for trivy's cache lock
# (a lost lock reads as "no facts", so planning input would vary run to run).
_IMAGE_SCAN_LOCKS: dict[str, threading.Lock] = {}
_IMAGE_SCAN_LOCKS_GUARD = threading.Lock()


def _image_scan_lock(image: str) -> threading.Lock:
    with _IMAGE_SCAN_LOCKS_GUARD:
        return _IMAGE_SCAN_LOCKS.setdefault(image, threading.Lock())


def _image_package_open_vulns(issue: dict, facts: dict | None) -> list | None:
    """Every open vulnerability of this finding's package in its image, right now.

    For a language package (pip, npm, ...) installed in the image: one
    package often has several findings, each with its own fixed version, and
    planned one at a time they race. Read-only, on the fix target. None when
    unknown.
    """
    package = (facts or {}).get("package")
    source = issue.get("source") or ""
    image = rescan_builder.image_ref_for(source, issue.get("resource_name"))
    if not isinstance(package, str) or not image:
        return None
    try:
        from ..fixer.config import load_config_from_settings  # noqa: PLC0415
        from ..fixer.tools.remote_exec import RemoteExecutor  # noqa: PLC0415

        cmd, parse = rescan_builder.build_image_package_vulns_read(image=image, package=package)
        instance = _fix_target_instance(source)
        if not instance:
            return None
        cfg = load_config_from_settings()
        with _image_scan_lock(image):
            r = RemoteExecutor(instance, region=cfg.aws_region, config=cfg).run_command(
                cmd, timeout_s=600
            )
    except Exception:  # noqa: BLE001
        return None
    return parse(r.stdout or "", r.stderr or "", r.exit_code)


_APT_PKG_TYPES = frozenset({"debian", "ubuntu"})
_APT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]{0,127}$")


# Run inside a throwaway container of the image: use the image's own apt
# sources; if they fail (an end-of-life release whose mirrors are gone), try
# the distribution's standard archive for the same release. Prints which
# sources answered, then apt-cache madison for the requested packages.
_APT_PROBE = r"""
. /etc/os-release 2>/dev/null
if apt-get update -qq >/dev/null 2>&1; then
  echo VOP_APT_SRC=configured
else
  c="${VERSION_CODENAME:-}"
  [ -n "$c" ] || exit 7
  case "${ID:-}" in
    debian)
      if [ "${VERSION_ID%%.*}" -ge 11 ] 2>/dev/null; then s="$c-security"; else s="$c/updates"; fi
      printf 'deb http://archive.debian.org/debian %s main\ndeb http://archive.debian.org/debian-security %s main\n' "$c" "$s" > /tmp/vop-archive.list ;;
    ubuntu)
      printf 'deb http://old-releases.ubuntu.com/ubuntu %s main universe\ndeb http://old-releases.ubuntu.com/ubuntu %s-updates main universe\ndeb http://old-releases.ubuntu.com/ubuntu %s-security main universe\n' "$c" "$c" "$c" > /tmp/vop-archive.list ;;
    *) exit 7 ;;
  esac
  apt-get -o Dir::Etc::sourcelist=/tmp/vop-archive.list -o Dir::Etc::sourceparts=- \
    -o Acquire::Check-Valid-Until=false update -qq >/dev/null 2>&1 || exit 7
  echo VOP_APT_SRC=archive
  sed 's/^/VOP_APT_LIST /' /tmp/vop-archive.list
  export APT_OPTS="-o Dir::Etc::sourcelist=/tmp/vop-archive.list -o Dir::Etc::sourceparts=-"
fi
echo VOP_APT_BEGIN
apt-cache $APT_OPTS madison __NAMES__
echo VOP_APT_END
"""


def _image_apt_versions(
    issue: dict, packages: list[str]
) -> tuple[dict[str, list[str]], list[str]] | None:
    """Versions of `packages` the image's apt can install now, and from which sources.

    Read-only, in a throwaway container of the image. Debian/Ubuntu mirrors
    keep only the release build and the newest update, so a scanner's
    fixed_version is often not installable as an exact pin. When the image's
    configured sources are gone (an end-of-life release), the distribution's
    standard archive for that release is tried: returns its source lines as
    the second element (empty when the configured sources work). None when
    unknown: then nothing is checked.
    """
    source = issue.get("source") or ""
    image = rescan_builder.image_ref_for(source, issue.get("resource_name"))
    names = sorted({p for p in packages if _APT_NAME_RE.match(p or "")})
    if not image or not names:
        return None
    script = _APT_PROBE.replace("__NAMES__", " ".join(names))
    cmd = f"docker run --rm --entrypoint sh {image} -c {shlex.quote(script)}"
    try:
        from ..fixer.config import load_config_from_settings  # noqa: PLC0415
        from ..fixer.tools.remote_exec import RemoteExecutor  # noqa: PLC0415

        instance = _fix_target_instance(source)
        if not instance:
            return None
        cfg = load_config_from_settings()
        with _image_scan_lock(image):
            r = RemoteExecutor(instance, region=cfg.aws_region, config=cfg).run_command(
                cmd, timeout_s=240
            )
    except Exception:  # noqa: BLE001
        return None
    out = r.stdout or ""
    if r.exit_code != 0 or "VOP_APT_BEGIN" not in out or "VOP_APT_END" not in out:
        return None
    archive = [
        ln[len("VOP_APT_LIST ") :].strip()
        for ln in out.splitlines()
        if ln.startswith("VOP_APT_LIST ")
    ]
    if "VOP_APT_SRC=archive" in out and not archive:
        return None
    body = out.split("VOP_APT_BEGIN", 1)[1].split("VOP_APT_END", 1)[0]
    found: dict[str, list[str]] = {}
    for line in body.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) >= 2 and parts[0] in names and parts[1]:
            versions = found.setdefault(parts[0], [])
            if parts[1] not in versions:
                versions.append(parts[1])
    return (found, archive) if found else None


def _release_fixing_all(package: str, vulns: list) -> str | None:
    """The lowest release that fixes every open finding of a pip package, with what it needs.

    Per finding the lowest listed fixed version; the highest of those fixes
    them all. Its Requires-Python and dependencies come from PyPI, so the
    plan can see up front whether the image's Python and the other pins fit.
    None when it cannot be determined.
    """
    from packaging.version import InvalidVersion, Version  # noqa: PLC0415

    from .plan_validators import _pypi_release_meta  # noqa: PLC0415

    floors: list[tuple[Version, str]] = []
    for v in vulns:
        fixes = []
        for raw in (v.fixed_version or "").split(","):
            try:
                fixes.append((Version(raw.strip()), raw.strip()))
            except InvalidVersion:
                continue
        if not fixes:
            return None  # a finding with no published fix: no single release fixes all
        floors.append(min(fixes))
    if not floors:
        return None
    _, version = max(floors)
    meta = _pypi_release_meta(package, version)
    if not meta:
        return f"{package} {version}"
    requires_python, requires_dist = meta
    deps = [d for d in requires_dist if "extra ==" not in d]
    return (
        f"{package} {version}"
        + (f" (requires Python {requires_python}" if requires_python else " (")
        + ("; depends on " + ", ".join(deps[:12]) if deps else "")
        + ")"
    )


def _image_python_version(issue: dict) -> str | None:
    """The Python version inside the finding's image (read-only, throwaway container)."""
    source = issue.get("source") or ""
    image = rescan_builder.image_ref_for(source, issue.get("resource_name"))
    if not image:
        return None
    cmd = f"docker run --rm --entrypoint python {image} -c " + shlex.quote(
        "import platform; print(platform.python_version())"
    )
    try:
        from ..fixer.config import load_config_from_settings  # noqa: PLC0415
        from ..fixer.tools.remote_exec import RemoteExecutor  # noqa: PLC0415

        instance = _fix_target_instance(source)
        if not instance:
            return None
        cfg = load_config_from_settings()
        r = RemoteExecutor(instance, region=cfg.aws_region, config=cfg).run_command(
            cmd, timeout_s=120
        )
    except Exception:  # noqa: BLE001
        return None
    v = (r.stdout or "").strip().splitlines()[-1:] or [""]
    return v[0] if r.exit_code == 0 and re.fullmatch(r"\d+\.\d+(\.\d+)?", v[0]) else None


def _image_cve_packages(issue: dict) -> list[str] | None:
    """Every package in the target image that carries this finding's CVE right now.

    One CVE usually ships in several binary packages (libc6 and libc-bin), but
    a finding names only one; SA-4 judges the CVE across the whole image.
    Read-only: the same trivy scan SA-4 judges with, run on the fix target.
    None when it cannot be determined (SA-3 then plans from the finding alone).
    """
    source = issue.get("source") or ""
    cve = issue.get("source_vuln_id") or ""
    if not (rescan_builder.is_supported(source) and rescan_builder.image_ref_for(source)):
        return None
    try:
        from ..fixer.config import load_config_from_settings  # noqa: PLC0415
        from ..fixer.tools.remote_exec import RemoteExecutor  # noqa: PLC0415

        plan = rescan_builder.build(source=source, source_vuln_id=cve, file_path=None)
        cfg = load_config_from_settings()
        instance = _fix_target_instance(source)
        if not instance:
            return None
        ex = RemoteExecutor(instance, region=cfg.aws_region, config=cfg)
        with _image_scan_lock(rescan_builder.image_ref_for(source) or source):
            r = ex.run_command(plan.command, timeout_s=600)
    except Exception:  # noqa: BLE001
        return None
    report = rescan_builder.parse_trivy_image_report(r.stdout or "", r.stderr or "", r.exit_code)
    if isinstance(report, str) or report[0] == 0:
        return None
    return [
        f"{m.package} {m.installed_version} (fixed in {m.fixed_version or 'no published fix'})"
        for m in report[2]
    ]


def container_image_execution_context(issue: dict, facts: dict | None = None) -> dict:
    """How a container-image finding is fixed: change the image's build, then rebuild.

    The fix shape follows from where the vulnerable package comes from, which
    SA-3 reads from the actual Dockerfile (pre-fetched as ground truth) and
    the scanner's facts. No fix is prescribed per lab or per CVE.
    """
    dockerfile = issue.get("file_path") or ""
    base = dockerfile.rsplit("/", 1)[-1].lower()
    if not (
        dockerfile.startswith("/")
        and (base.startswith("dockerfile") or base.endswith(".dockerfile"))
    ):
        # Not a Dockerfile (e.g. an image ref mangled into a path). Never
        # another lab's Dockerfile: SA-4 refuses a finding without one.
        dockerfile = "<unknown Dockerfile: SA-4 will refuse this finding>"
        build_dir = "<unknown>"
    else:
        build_dir = issue.get("working_directory") or dockerfile.rsplit("/", 1)[0]
    # Same resolver SA-4 uses for backup, rebuild, rollback and the re-scan.
    image_ref = (
        rescan_builder.image_ref_for(issue.get("source") or "", issue.get("resource_name"))
        or "<unknown image: SA-4 will refuse this finding>"
    )
    ctx: dict[str, Any] = {
        "target_type": "container_image",
        "fix_approach": (
            "Fix the image's build, then rebuild it. Decide HOW from the Dockerfile content "
            "(given as GROUND TRUTH) and scanner_finding:\n"
            "1. The Dockerfile installs the package with a version pin (e.g. 'pkg=1.2-3'): remove "
            "the pin so the package manager installs the current patched build.\n"
            "2. The Dockerfile does not install the package (it is inherited from the base "
            "image): add an upgrade of it in a RUN line right after the final FROM line, using "
            "the image's package manager (Debian/Ubuntu: 'apt-get update && apt-get install -y "
            "--only-upgrade <pkg> ...'; Alpine: 'apk upgrade --no-cache <pkg>'; RHEL family: "
            "'dnf -y upgrade <pkg>' or 'yum -y update <pkg>'). For a language package (pip, npm, "
            "jar), raise its version where the Dockerfile installs it to at least fixed_version. "
            "If that release needs a newer language runtime than the image has (see "
            "scanner_finding.image_python_version and release_fixing_all_open_findings), the "
            "fix also moves FROM to a tag of the same image with that runtime (same variant, "
            "e.g. -slim), and raises the pins the release's dependencies require.\n"
            "3. Or move FROM to a base image tag whose OS release ships fixed_version. A newer "
            "application version on the same OS release does not change OS packages.\n"
            "fixed_version is the MINIMUM safe version, not an install target. Debian and "
            "Ubuntu mirrors keep only the newest build of each package, so pinning an exact "
            "older build (pkg=<fixed_version>) usually fails with 'version not found'. Get a "
            "version >= fixed_version by removing the pin or with --only-upgrade.\n"
            "Do not invent edits the Dockerfile does not support: only change lines that exist.\n"
            "If fix_status is not 'fixed' or there is no fixed_version, no patched package is "
            "published; say so in the package rather than claiming a fix.\n"
            "Rebuild with docker build --no-cache so the change actually lands in the image."
        ),
        "cve_scope": (
            "SA-4 judges the CVE across the whole rebuilt image: it is fixed only when NO package "
            "still carries it. Packages built from the same source package (e.g. libc6 and "
            "libc-bin from glibc) usually share a CVE; upgrade them together. "
            "scanner_finding.packages_with_this_cve, when present, lists every package in the "
            "image that carries it now: the fix must cover all of them."
        ),
        "dockerfile_path": dockerfile,
        "build_directory": build_dir,
        "image_ref": image_ref,
        "rebuild_command": f"cd {build_dir} && docker build --no-cache -t {image_ref} .",
        "rescan_command": f"trivy image --scanners vuln {image_ref}",
        "rescan_filter_note": (
            "SA-4 runs the authoritative re-scan itself on the rebuilt local image and passes "
            "only when this CVE is gone from every package. Emit exactly one validation_test "
            "with is_rescan=true whose command is rescan_command, with expected='0 packages "
            "carry <CVE>'. Never pipe it to grep and never append `|| true`: both hide a "
            "crashed scanner as a pass."
        ),
        "remediation_steps_rules": (
            "remediation_steps contain only the fix: the Dockerfile edit, then the rebuild "
            "(rebuild_command). SA-4 backs up the Dockerfile and the image itself. Edit the "
            "Dockerfile with #EDIT_FILE (edit_file_marker): the SEARCH text is copied verbatim "
            "from the GROUND TRUTH Dockerfile and must occur exactly once. Edit only "
            "dockerfile_path: it is the one file SA-4 restores on rollback. Put checks in "
            "validation_tests. Keep inserted Dockerfile lines free of 'rm' cleanup: SA-4's "
            "safety gate refuses any command containing 'rm -rf'."
        ),
        "edit_file_marker": _EDIT_BLOCK_SPEC,
        "prohibited_commands": [
            "apt-get / yum / dnf / apk run on the host (the fix goes into the Dockerfile)",
            "edits to /etc/ or /usr/ on the host",
            "docker push (no registry credentials on the fix target)",
            "`| grep -c ... || true` as a re-scan or verify step (it hides a crashed scanner as a pass)",
            "expecting zero total vulnerabilities (other CVEs in the image are separate findings)",
        ],
    }
    if facts:
        ctx["scanner_finding"] = facts
    # connection_registry's free-text `fix_pattern` is deliberately NOT passed:
    # it is a hand-written per-lab recipe ("remove the pin", "ONLY use tag X")
    # that overrides what the Dockerfile and the scanner actually say. The
    # registry supplies paths; the fix follows from the facts.
    if issue.get("pkg_name_filter"):
        ctx["pkg_name_filter"] = issue["pkg_name_filter"]
    return ctx


# Structured edits: the escape-free block form SA-4 parses (fixer/tools/edit_file.py).
# Code is full of quotes and backslashes; a JSON payload inside SA-3's own JSON
# output needs double escaping, which is the most common way an edit fails to
# parse. The block form carries the text verbatim.
_EDIT_BLOCK_SPEC = (
    "USE THIS FORM (no escaping of any kind):\n"
    "  #EDIT_FILE <absolute path>\n"
    "  <<<<<<< SEARCH\n"
    "  <exact current text, copied verbatim from the ground truth, any number of lines>\n"
    "  =======\n"
    "  <replacement text>\n"
    "  >>>>>>> REPLACE\n"
    "Each marker on its own line, at the same indentation as the #EDIT_FILE line; the text "
    "between them is taken exactly as written (keep the code's own indentation). The "
    "SEARCH text is ONE run of adjacent lines of the file, including any blank or "
    "comment lines between them; lines that are not next to each other need one "
    "#EDIT_FILE step each. The "
    "older JSON form is still accepted but needs every quote and backslash escaped.\n\n"
)
_VERIFY_BLOCK_SPEC = (
    "USE THIS FORM (no escaping of any kind):\n"
    "  #VERIFY_ABSENT <absolute path>\n"
    "  <<<<<<< ABSENT\n"
    "  <exact text that must no longer be in the file>\n"
    "  >>>>>>> END\n\n"
)


def _syntax_check_for(path: str | None) -> str:
    """A syntax check for the edited file's language, or an instruction to skip it."""
    p = path or "<file>"
    low = p.lower()
    if low.endswith(".py"):
        return f"python3 -m py_compile {p}"
    if low.endswith((".js", ".mjs", ".cjs")):
        return f"node --check {p}"
    if low.endswith((".sh", ".bash")):
        return f"bash -n {p}"
    return "no standard syntax check for this file type; omit the step"


def _sa4_rescan_command(issue: dict, fallback: str) -> str:
    """The exact re-scan command SA-4 will run for this finding, or `fallback`."""
    try:
        return rescan_builder.build(
            source=issue.get("source") or "",
            source_vuln_id=issue.get("source_vuln_id") or "",
            file_path=issue.get("file_path"),
        ).command
    except rescan_builder.BuilderError:
        return fallback


def _package_open_findings(issue: dict, facts: dict | None) -> list[str] | None:
    """Every open vulnerability of this finding's package in its manifest, as text for SA-3."""
    vulns = _package_open_vulns(issue, facts)
    if vulns is None:
        return None
    return [
        f"{v.vuln_id}: installed {v.installed_version}, fixed in {v.fixed_version or 'no published fix'}"
        for v in vulns
    ]


def _package_open_vulns(issue: dict, facts: dict | None) -> list | None:
    """Every open vulnerability of this finding's package in its manifest, right now.

    One package often has several findings, each with its own fixed version.
    Planned one at a time they race: whichever runs first picks its own minimum
    and the rest fail. Given all of them, SA-3 can choose one version that
    fixes every one. Read-only, on the fix target. None when unknown.
    """
    package = (facts or {}).get("package")
    path = issue.get("file_path")
    if not isinstance(package, str) or not isinstance(path, str):
        return None
    try:
        from ..fixer.config import load_config_from_settings  # noqa: PLC0415
        from ..fixer.tools.remote_exec import RemoteExecutor  # noqa: PLC0415

        cmd, parse = rescan_builder.build_package_vulns_read(file_path=path, package=package)
        instance = _fix_target_instance(issue.get("source") or "")
        if not instance:
            return None
        cfg = load_config_from_settings()
        r = RemoteExecutor(instance, region=cfg.aws_region, config=cfg).run_command(
            cmd, timeout_s=cfg.rescan_timeout_s
        )
    except Exception:  # noqa: BLE001
        return None
    vulns = parse(r.stdout or "", r.stderr or "", r.exit_code)
    if vulns is None:
        return None
    base = path.rsplit("/", 1)[-1]
    # trivy names targets relative to the scanned directory (the manifest's
    # own), so this manifest is exactly its file name; sub/requirements.txt
    # is a different manifest.
    return [v for v in vulns if v.target.removeprefix("./") == base]


def dependency_manifest_execution_context(issue: dict, facts: dict | None = None) -> dict:
    """Dependency-manifest findings (trivy-fs / snyk-appsec / dependabot).

    The fix is a version change in the manifest, decided from the manifest
    itself (ground truth) and the scanner's facts for this finding.
    """
    ctx: dict[str, Any] = {
        "target_type": "dependency_manifest",
        "fix_approach": (
            "Edit the dependency manifest (requirements.txt / package.json / pom.xml / "
            "go.mod / ...) so the vulnerable package resolves to a fixed version. The "
            "manifest IS the artifact; there is no IaC or container layer.\n"
            "Use scanner_finding: change the pin from installed_version to a version that "
            "is >= fixed_version. fixed_version may list several versions, one per release "
            "line (e.g. '2.2.5, 2.3.2'): choose the smallest listed version that is >= "
            "installed_version (the smallest change that fixes it). Keep the manifest's "
            "existing operator and format.\n"
            "Check the rest of the manifest (ground truth) for pins that constrain this "
            "package and keep them consistent.\n"
            "If scanner_finding has no fixed_version, no fixed release is published: say "
            "so in the package and do not claim a fix. Never remove a pin to 'get the "
            "latest': that is not reproducible and the re-scan may still flag it.\n"
            "scanner_finding.open_findings_same_package, when present, lists EVERY open "
            "vulnerability of this package in this manifest. Choose ONE version that is >= "
            "the fixed version of each of them (for a list of fixed versions, satisfy at "
            "least one of its versions), so a single edit fixes them all; a version that "
            "fixes only this finding leaves the others open and their fixes would conflict."
        ),
        "rescan_command": (
            "trivy fs --scanners vuln "
            + ((issue.get("file_path") or "").rsplit("/", 1)[0] or "/opt/vuln-labs/appsec-lab")
        ),
        "rescan_filter_note": _authoritative_rescan_note("vulnerability id"),
        "edit_guidance": (
            "Use the #EDIT_FILE structured tool. old_text is the vulnerable pin line copied "
            "VERBATIM from the ground-truth file (exact name, operator, version, casing); "
            "new_text is the same line with the fixed version."
        ),
        "edit_file_marker": _EDIT_BLOCK_SPEC
        + (
            "To emit a structured edit, put this in the step's Command block:\n"
            "  #EDIT_FILE\n"
            '  {"path": "<absolute path to manifest file>",\n'
            '   "old_text": "<exact current pin line>",\n'
            '   "new_text": "<same line with the fixed version>"}\n\n'
            "Rules:\n"
            "  - old_text must match exactly ONCE in the file\n"
            "  - path must be absolute (starts with /)\n"
            "  - Executor auto-backups the file before writing\n"
            "  - No shell escaping needed (base64 transport)"
        ),
        "verify_absent_marker": _VERIFY_BLOCK_SPEC
        + (
            "To check the vulnerable pin is gone after the edit:\n"
            "  #VERIFY_ABSENT\n"
            '  {"path": "<absolute path to manifest>",\n'
            '   "pattern": "<exact old pin line>"}\n\n'
            "Exit 0 = pin absent (success). Exit 3 = still present (fail)."
        ),
        "structural_constraint": (
            "remediation_steps, in order: "
            "1. Backup the manifest (cp file file.bak-<timestamp>), "
            "2. #EDIT_FILE the pin, "
            "3. #VERIFY_ABSENT the old pin. "
            "Nothing else: do not run a package manager (the fix is the manifest, not "
            "the runtime). The re-scan belongs only in validation_tests."
        ),
        "batch_mode_guidance": (
            "BATCH MODE: when the payload has `additional_findings`, all target the SAME "
            "manifest. Emit ONE pathway: backup once, then one #EDIT_FILE per vulnerable "
            "pin, then one #VERIFY_ABSENT per old pin, and one validation_test per distinct "
            "vulnerability id using rescan_command."
        ),
        "prohibited_commands": [
            "terraform (no IaC layer for this target)",
            "docker build (manifest fix, not container rebuild)",
            "sudo reboot",
            "pip / npm / mvn / go install, download or dry-run (the fix is the manifest pin)",
            "apt-get / yum (not an OS package vulnerability)",
            "removing a version pin without a fixed version",
            "`| grep -c ... || true` as a re-scan or verify step (it hides a crashed scanner as a pass)",
            "rm or unlink on manifest files (edit in place, never delete)",
        ],
    }
    if facts:
        ctx["scanner_finding"] = facts
    return ctx


def serverless_execution_context(issue: dict) -> dict:
    """Serverless findings: Lambda handler source or the Terraform that defines it."""
    # Serverless Lambda findings from custom Semgrep rules can target
    # EITHER Lambda handler source (.py) OR the Terraform config that
    # defines the function (.tf). These need DIFFERENT strategies:
    #   .py  → CodeEditStrategy → supports #EDIT_FILE structured edits
    #   .tf  → IaCStrategy      → shell-only, needs sed + terraform apply
    # Same scanner, same re-scan command, but different execute() shape.
    _serverless_fp = (issue.get("file_path") or "").lower()
    _is_iac = _serverless_fp.endswith((".tf", ".tf.json", ".yaml", ".yml", ".json"))
    if _is_iac:
        return {
            "target_type": "iac_terraform",
            "fix_approach": (
                "Edit the Terraform (.tf) file to replace the hardcoded secret with a "
                "reference to aws_secretsmanager_secret_version / data.aws_ssm_parameter "
                "/ var.<name>. The .tf file IS the artifact. Fix by editing the source "
                "in place with sed, then reconcile the deployed state via terraform apply "
                "so the drift-check semgrep re-scan sees the corrected file."
            ),
            "file_base_path": "/opt/vuln-labs/serverless-lab",
            "rescan_command": _sa4_rescan_command(
                issue, "semgrep scan --config /opt/vuln-labs/results/serverless-rules.yaml --json"
            ),
            "rescan_filter_note": _authoritative_rescan_note("rule_id"),
            "edit_guidance": (
                "USE sed -i FOR ALL EDITS on .tf files. IaC strategy runs your steps as "
                "shell commands only — it does NOT interpret #EDIT_FILE or #VERIFY_ABSENT "
                "markers. Emitting those markers here causes exit=127 ('{path:: not found') "
                "because the shell sees the JSON payload as a command.\n\n"
                "Write the sed expression against the exact line in the ground-truth "
                "file: anchor it on that line's text, use a delimiter that does not occur "
                "in it (e.g. |), and replace only the literal value with a reference "
                "(var.<name>, a Secrets Manager or SSM data source). Verify the literal is "
                "gone with `! grep -qF '<exact literal>' <file>` (exits 0 only when absent)."
            ),
            "structural_constraint": (
                "Step order MUST be: "
                "1. Backup (cp file file.bak-timestamp), "
                "2. sed -i to replace the hardcoded literal with a reference, "
                "3. terraform validate (syntax check), "
                "4. terraform apply -auto-approve (reconcile deployed state — required "
                "so downstream re-scans see the file that matches deployed reality). "
                "The scanner re-scan belongs EXCLUSIVELY in validation_tests with "
                "is_rescan=true.\n\n"
                "CRITICAL — terraform apply syntax: NEVER pass the config directory as a "
                "positional argument. `terraform apply -auto-approve` (no path) is correct "
                "because cwd is already set. `terraform apply -auto-approve /opt/vuln-labs/"
                "serverless-lab` FAILS with 'Failed to load ... as a plan file' — that "
                "positional slot expects a saved plan file from `terraform plan -out=X`, "
                "NOT a config directory."
            ),
            "prohibited_commands": [
                "#EDIT_FILE marker (IaCStrategy does not interpret it — use sed -i)",
                "#VERIFY_ABSENT marker (IaCStrategy does not interpret it — use grep)",
                "cat >> file << EOF (append leaves the vulnerable literal in place)",
                "docker build (this is Terraform, not a container)",
                "pip install / apt-get (not a package fix)",
                "sudo reboot",
                "rm or unlink on .tf files (edit in place, never delete)",
                "semgrep --config <dotted.rule.id> (--config takes a FILE PATH "
                "like /opt/vuln-labs/results/serverless-rules.yaml)",
                "terraform apply <path> (positional path = saved plan file only. Use "
                "`terraform apply -auto-approve` with no path — cwd is already set)",
            ],
        }
    else:
        return {
            "target_type": "source_code",
            "fix_approach": (
                "Edit the Lambda handler source file to replace the vulnerable code "
                "pattern with the secure equivalent. The source file IS the artifact. "
                "Fix the code directly: os.environ.get() or Secrets Manager lookup for "
                "hardcoded secrets, parameterized queries for SQLi, subprocess with list "
                "args for command injection, strong algorithms for weak hashing, etc. "
                "The specific secure pattern should be derived from the CWE classification "
                "in the finding and the ground-truth file content provided."
            ),
            "file_base_path": "/opt/vuln-labs/serverless-lab",
            "rescan_command": _sa4_rescan_command(
                issue, "semgrep scan --config /opt/vuln-labs/results/serverless-rules.yaml --json"
            ),
            "rescan_filter_note": _authoritative_rescan_note("rule_id"),
            "syntax_check": _syntax_check_for(issue.get("file_path")),
            "edit_guidance": (
                "PREFERRED: use the #EDIT_FILE structured tool for ALL source-code edits. "
                "Emit it as a step's Command block (see edit_file_marker spec below). "
                "The executor does exact-string replace with no shell parsing of the "
                "payload — so f-strings, quotes, curly braces, backslashes, and any "
                "regex metacharacters pass through untouched. This eliminates the "
                "entire class of sed/quoting failures. Use #EDIT_FILE for both "
                "single-line and multi-line edits.\n\n"
                "DO NOT use `cat >> file << EOF` to APPEND new code — it leaves the "
                "vulnerable code in place and adds an unused function below it. "
                "Always replace the vulnerable lines in-place via #EDIT_FILE so the "
                "callers of the original code path actually change."
            ),
            "edit_file_marker": _EDIT_BLOCK_SPEC
            + (
                "To emit a structured edit, put this in the step's Command block:\n"
                "  #EDIT_FILE\n"
                '  {"path": "<absolute file path>",\n'
                '   "old_text": "<exact substring currently in the file — must match ONCE>",\n'
                '   "new_text": "<what it becomes after edit>"}\n\n'
                "CRITICAL — old_text composition rules:\n"
                "  - The GROUND TRUTH file content is provided to you at the top of "
                "this conversation. Copy old_text VERBATIM byte-for-byte from that "
                "content. Do NOT add characters that aren't in the file.\n"
                "  - old_text must uniquely locate the edit — include surrounding "
                "lines if the vulnerable pattern appears multiple times.\n"
                "  - old_text and new_text cannot be identical (no-op rejected).\n\n"
                "  - Imports: if new_text uses a module or name the ground-truth file does not "
                "import or define (e.g. os.getenv in a file without `import os`), add the import "
                "in its own #EDIT_FILE that extends an existing import line or the first line of "
                "the file. SA-4 rolls back any edit that introduces an undefined name.\n\n"
                "CRITICAL — new_text must FULLY REMOVE the vulnerable pattern.\n"
                "After the edit, a #VERIFY_ABSENT check runs against the vulnerable "
                "substring. If ANY occurrence of the vulnerable pattern remains in "
                "new_text, verification FAILS and the fix rolls back. Replace, don't wrap.\n\n"
                "Common mistakes that cause the wrap trap:\n"
                "  ✗ Vulnerable: `response = requests.get(target_url)`\n"
                "    Wrong fix : `if is_safe(target_url): response = requests.get(target_url)` "
                "— `requests.get(target_url)` STILL PRESENT, verify_absent will fail\n"
                "  ✓ Right fix : `p = urlparse(target_url); "
                "if p.netloc in ALLOWLIST: response = requests.get(p.geturl())` "
                "— original literal is gone\n\n"
                "  ✗ Vulnerable: `hashlib.md5(x)`\n"
                "    Wrong fix : `hashlib.sha256(hashlib.md5(x).hexdigest())` "
                "— `hashlib.md5(` still there\n"
                "  ✓ Right fix : `hashlib.sha256(x)`\n\n"
                "Rule of thumb: if the vulnerable identifier (function name, call, literal) "
                "appears anywhere in new_text, redesign the fix. Wrappers, comments, string "
                "concatenations that include the vulnerable token all fail verify_absent."
            ),
            "verify_absent_marker": _VERIFY_BLOCK_SPEC
            + (
                "For verify steps that check a vulnerable pattern is GONE from a file "
                "after the edit, PREFER the structured #VERIFY_ABSENT marker over "
                "shell grep. Shell grep is brittle: quoting the pattern is error-prone, "
                "grep exits 1 when zero matches are found (which is the SUCCESS state "
                "for absence checks), and `|| true` is easy to forget.\n\n"
                "To emit a structured absence check:\n"
                "  #VERIFY_ABSENT\n"
                '  {"path": "<absolute file path>",\n'
                '   "pattern": "<vulnerable substring that must NOT appear in the file>"}\n\n'
                "Rules:\n"
                "  - Exit 0 = pattern absent (success). Exit 3 = still present (fail).\n"
                "  - `pattern` is checked with exact substring match — NO regex.\n"
                "  - Include enough of the vulnerable line to avoid false positives "
                "from unrelated code with the same substring (e.g., prefer "
                '`AWS_ACCESS_KEY = "AKIA` over the bare `AWS_ACCESS_KEY`, which '
                "matches both hardcoded values AND the fixed code's dict lookup "
                "`secret['AWS_ACCESS_KEY']`)."
            ),
            "structural_constraint": (
                "Step order MUST be: "
                "1. Backup (cp file file.bak-timestamp), "
                "2. Edit source (#EDIT_FILE), "
                "3. Verify edit (#VERIFY_ABSENT the vulnerable substring), "
                "4. Syntax check (the syntax_check command; omit if there is none). "
                "The re-scan belongs EXCLUSIVELY in validation_tests with is_rescan=true."
            ),
            "batch_mode_guidance": _CODE_BATCH_GUIDANCE,
            "prohibited_commands": [
                "terraform (no IaC layer for this target — Lambda code, not infra)",
                "docker build (source code fix, not container rebuild)",
                "sudo reboot",
                "apt-get / yum (not a package vulnerability)",
                "pip install (fix the source code, not dependencies)",
                "aws lambda update-function-code (deploy belongs to CI/CD)",
                "cat >> file (APPEND leaves the vulnerable code in place — use #EDIT_FILE)",
                "`| grep -c ... || true` as a re-scan or verify step (it hides a crashed scanner as a pass)",
                "rm or unlink on source files (edit in place, never delete)",
                "semgrep --config <dotted.rule.id> (--config takes a FILE PATH like "
                "/opt/vuln-labs/results/serverless-rules.yaml, not the rule ID)",
            ],
        }


def source_code_execution_context(issue: dict) -> dict:
    """SAST findings on application source (semgrep / bandit / sonarqube / gosec)."""
    return {
        "target_type": "source_code",
        "fix_approach": (
            "Edit the source file to replace the vulnerable code pattern with the secure "
            "equivalent. The source file IS the artifact — there is no IaC, container, or "
            "cloud layer. Fix the code directly: parameterized queries for SQLi, input "
            "escaping for XSS, subprocess with list args for command injection, "
            "os.environ.get() for hardcoded secrets, strong algorithms for weak hashing, "
            "etc. The language and specific secure pattern should be derived from the "
            "file extension and CWE classification in the finding."
        ),
        "file_base_path": "/opt/vuln-labs/appsec-lab",
        "rescan_command": _sa4_rescan_command(
            issue, "semgrep scan --config /opt/vuln-labs/results/semgrep-rules.yaml --json"
        ),
        "rescan_filter_note": _authoritative_rescan_note("rule_id"),
        "syntax_check": _syntax_check_for(issue.get("file_path")),
        "edit_guidance": (
            "PREFERRED: use the #EDIT_FILE structured tool for ALL source-code edits. "
            "Emit it as a step's Command block (see edit_file_marker spec below). "
            "The executor does exact-string replace with no shell parsing of the "
            "payload — so f-strings, quotes, curly braces, backslashes, and any "
            "regex metacharacters pass through untouched. This eliminates the "
            "entire class of sed/quoting failures. Use #EDIT_FILE for both "
            "single-line and multi-line edits.\n\n"
            "Do not rewrite the whole file (cat > file << EOF) or use sed for "
            "multi-line changes: a full rewrite can silently change unrelated code."
        ),
        "edit_file_marker": _EDIT_BLOCK_SPEC
        + (
            "To emit a structured edit, put this in the step's Command block:\n"
            "  #EDIT_FILE\n"
            '  {"path": "<absolute file path>",\n'
            '   "old_text": "<exact substring currently in the file — must match ONCE>",\n'
            '   "new_text": "<what it becomes after edit>"}\n\n'
            "CRITICAL — old_text composition rules:\n"
            "  - The GROUND TRUTH file content is provided to you at the top of "
            "this conversation. Copy old_text VERBATIM byte-for-byte from that "
            "content. Do NOT add characters that aren't in the file (parens, "
            "quotes, whitespace) — the tool does exact-string match, and any "
            "difference means no match found.\n"
            "  - Common composition mistakes to avoid:\n"
            '      • Wrapping in parens: file has `query = f"..."` — do NOT '
            'emit `query = (f"...")` in old_text\n'
            "      • Adding trailing whitespace or newlines not in the file\n"
            '      • "Cleaning up" quotes (single↔double) or spacing\n'
            "  - old_text must uniquely locate the edit — include surrounding "
            "lines if the vulnerable pattern appears multiple times\n"
            "  - old_text and new_text cannot be identical (no-op rejected)\n"
            "  - JSON strings: escape internal quotes and backslashes per JSON rules\n\n"
            "  - Imports: if new_text uses a module or name the ground-truth file does not "
            "import or define (e.g. os.getenv in a file without `import os`), add the import "
            "in its own #EDIT_FILE that extends an existing import line or the first line of "
            "the file. SA-4 rolls back any edit that introduces an undefined name.\n\n"
            "CRITICAL — new_text must FULLY REMOVE the vulnerable pattern:\n"
            "  - After the edit, a #VERIFY_ABSENT check runs against the "
            "vulnerable substring. If ANY occurrence of the vulnerable pattern "
            "remains in new_text, verification FAILS and the fix rolls back.\n"
            "  - Examples of the mistake:\n"
            "      • Fixing `resp = urllib.request.urlopen(endpoint)` with "
            "new_text that still contains `urllib.request.urlopen` (e.g., adding "
            "a wrapper but keeping the call) — check for the SUBSTRING absence\n"
            "      • Fixing `pickle.loads(x)` with new_text containing "
            "`json.loads(x); # was: pickle.loads(x)` — the comment still has the "
            "vulnerable substring\n"
            "      • Fixing `hashlib.md5(...)` with `hashlib.sha256(hashlib.md5(...))` "
            "— the old call is still there\n"
            "  - Rule: new_text must NOT contain any identifier or call from the "
            "vulnerable pattern. Replace, don't wrap.\n\n"
            "Other:\n"
            "  - path must be absolute (starts with /)\n"
            "  - Executor auto-backups the file before writing\n"
            "  - Executor auto-preserves indentation of multi-line new_text: if "
            "the line containing old_text is indented N spaces, every new_text "
            "line AFTER the first will be prefixed with the same indent. You can "
            "write new_text with lines at column 0 (`import json\\nx = json.loads(d)`) "
            "— the executor aligns them to the surrounding block.\n"
            "  - No shell escaping needed for the payload — base64 transport."
        ),
        "verify_absent_marker": _VERIFY_BLOCK_SPEC
        + (
            "For verify steps that check a vulnerable pattern is GONE from a file "
            "after the edit, PREFER the structured #VERIFY_ABSENT marker over "
            "shell grep. Shell grep is brittle: quoting the pattern is error-prone, "
            "grep exits 1 when zero matches are found (which is the SUCCESS state "
            "for absence checks), and `|| true` is easy to forget.\n\n"
            "To emit a structured absence check:\n"
            "  #VERIFY_ABSENT\n"
            '  {"path": "<absolute file path>",\n'
            '   "pattern": "<vulnerable substring that must NOT appear in the file>"}\n\n'
            "Rules:\n"
            "  - Exit 0 = pattern absent (success). Exit 3 = still present (fail).\n"
            "  - `pattern` is checked with exact substring match — NO regex, "
            "no glob, no fuzzy matching. Include enough of the vulnerable line to "
            "avoid false positives from unrelated code with the same substring.\n"
            "  - Same base64 transport as #EDIT_FILE — no shell escaping of the "
            "pattern needed. Curly braces, quotes, backslashes all safe.\n"
            "Use plain shell only for verifies that #VERIFY_ABSENT can't express "
            "(e.g., checking a NEW pattern is PRESENT, or running py_compile / "
            "the scanner re-scan which belong in validation_tests anyway)."
        ),
        "structural_constraint": (
            "Step order MUST be: "
            "1. Backup (cp file file.bak-timestamp), "
            "2. Edit source (#EDIT_FILE), "
            "3. Verify edit (#VERIFY_ABSENT the vulnerable substring), "
            "4. Syntax check (the syntax_check command; omit if there is none). "
            "The re-scan belongs EXCLUSIVELY in validation_tests."
        ),
        "batch_mode_guidance": _CODE_BATCH_GUIDANCE,
        "prohibited_commands": [
            "terraform (no IaC layer for this target)",
            "docker build (source code fix, not container rebuild)",
            "sudo reboot",
            "apt-get / yum (not a package vulnerability)",
            "pip install (fix the source code, not dependencies)",
            "`| grep -c ... || true` as a re-scan or verify step (it hides a crashed scanner as a pass)",
            "rm or unlink on source files (edit in place, never delete)",
        ],
    }


def execution_context_for(issue: dict) -> dict | None:
    """The scanner-specific execution context, shared by the agentic and fallback planners.

    Host-OS scanners are not covered here yet (their contexts live inline).
    """
    source = (issue.get("source") or "").lower()
    if "trivy-image" in source or "snyk-container" in source or "grype-image" in source:
        return container_image_execution_context(issue)
    if "trivy-fs" in source or "snyk-appsec" in source or "dependabot" in source:
        return dependency_manifest_execution_context(issue)
    if "serverless" in source:
        return serverless_execution_context(issue)
    if "semgrep" in source or "bandit" in source or "sonarqube" in source or "gosec" in source:
        return source_code_execution_context(issue)
    return None


def _load_prompt_v2(sb_pub) -> dict:
    """Load the v2.0 (AGENTIC) sub-agent-3 prompt. Both v1.4 (hybrid) and
    v2.0 (agent) are active in prompt_db — select by version explicitly."""
    resp = (
        sb_pub.table("prompt_db")
        .select("agent,version,model,prompt_text,parameters")
        .eq("agent", "sub-agent-3")
        .eq("version", "v2.0")
        .limit(1)
        .execute()
    )
    rows = resp.data or []
    if not rows:
        raise RuntimeError(
            "No sub-agent-3 v2.0 prompt row in prompt_db. "
            "Apply migration 0048_sub_agent_3_prompt_v2.sql."
        )
    return rows[0]


# =============================================================================
# Tool wrappers — closure captures per-run state (budget, run_id, emit_fn)
# =============================================================================
def _make_tools(
    budget: AgentBudget,
    run_id: str,
    emit_fn,
) -> list:
    """Wrap web_search + fetch_url as LangChain tools with per-run state
    baked in. LLM sees clean signatures (just the query/url arg).
    """

    @langchain_tool
    def web_search_tool(query: str) -> str:
        """Search the web for authoritative remediation guidance.

        Use this to find fix instructions for a specific CVE, IaC check ID
        (e.g. CKV_AWS_20), CWE (e.g. CWE-89), or resource + best-practice
        query. Returns up to 6 results, ranked by authority tier (Tier 1 =
        AWS/CIS/NVD/CISA docs, Tier 4 = blogs).

        Args:
            query: the search query — be specific, use identifiers.
        Returns:
            Formatted string listing each result's title, URL, tier, snippet.
        """
        result = web_search(query, budget, run_id=run_id, emit_fn=emit_fn)
        lines = [f"Search: {query}\nReturned {len(result['results'])} results:\n"]
        for i, r in enumerate(result["results"], start=1):
            lines.append(
                f"[{i}] Tier {r['authority_tier']} · {r['title']}\n"
                f"    URL: {r['url']}\n"
                f"    {r['snippet'][:300]}\n"
            )
        return "\n".join(lines)

    @langchain_tool
    def url_fetch_tool(url: str) -> str:
        """Fetch a URL and return its cleaned readable content.

        Use this to read a page found via web_search. Prefer Tier 1-2 URLs.
        Returns extracted markdown text with headings + code blocks preserved.

        Args:
            url: the URL to fetch — must be from a prior web_search result.
        Returns:
            Cleaned page content (up to 8000 chars, then truncated). If the
            page returned little/no extractable text (JS-rendered SPAs etc.),
            the response is prefixed with a WARNING telling you to find a
            different source before synthesizing.
        """
        result = fetch_url(url, budget, run_id=run_id, emit_fn=emit_fn)
        # If extraction was empty/thin, prepend an explicit directive so the
        # LLM cannot silently synthesize from a page that gave it 0 chars.
        warning = result.get("quality_warning")
        header_lines = [
            f"# {result['title']}" if result.get("title") else "",
            f"# URL: {result['final_url']}",
            f"# Chars extracted: {result['content_length']}",
        ]
        if warning:
            header_lines.append(
                f"# ⚠ CONTENT-QUALITY WARNING ({warning['level']}): {warning['directive']}"
            )
        header = "\n".join(line for line in header_lines if line)
        return f"{header}\n\n{result['text']}"

    return [web_search_tool, url_fetch_tool]


# =============================================================================
# Response content normalization
# =============================================================================
def _extract_text_content(content: Any) -> str:
    """Normalize LLM response.content to a plain text string.

    OpenAI returns `str`. Claude Sonnet (with cache_control) and Gemini 3.x
    return a `list` of content blocks like
      [{"type": "text", "text": "...", "extras": {"signature": "..."}}]
    where the actual text is inside `.text`. The old code `json.dumps(list)`
    serialized the WHOLE wrapper structure, which the JSON parser then
    couldn't dig through — the inner JSON (our RemediationPackage) stayed
    nested inside a `"text"` key and never got parsed.

    This helper handles both shapes:
      - str  → returned unchanged (OpenAI path untouched)
      - list of blocks → concatenate .text values from text-type blocks
      - fallback → json.dumps (legacy behavior)
    """
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if isinstance(block, dict):
                txt = block.get("text")
                if isinstance(txt, str) and txt:
                    parts.append(txt)
            elif isinstance(block, str):
                parts.append(block)
        if parts:
            return "".join(parts)
    return json.dumps(content, default=str)


# =============================================================================
# JSON extraction — the LLM's final message may or may not be pure JSON
# =============================================================================
def _try_parse_final_answer(
    text: str,
    *,
    run_id: str | None = None,
    emit_fn=None,
    context: str = "parse",
) -> LLMRemediationOutput | None:
    """Parse text as LLMRemediationOutput JSON. Handles common wrappings:
      - Bare JSON
      - JSON inside ```json ... ``` fences
      - JSON with leading/trailing prose (extract first {...} balanced block)
      - Common LLM syntax issues: trailing commas, single quotes, unescaped
        newlines inside string values

    On failure, if emit_fn+run_id supplied, logs a preview of the LLM output
    and the last validation error so the developer can see WHY it failed.
    """
    if not text or not text.strip():
        return None

    last_error = ""
    candidates = _candidate_json_slices(text)

    for candidate in candidates:
        try:
            return LLMRemediationOutput.model_validate_json(candidate)
        except Exception as e:  # noqa: BLE001
            last_error = f"{type(e).__name__}: {str(e)[:250]}"
            # Try a lenient repair for common syntax slips
            repaired = _repair_common_json_errors(candidate)
            if repaired and repaired != candidate:
                try:
                    return LLMRemediationOutput.model_validate_json(repaired)
                except Exception as e2:  # noqa: BLE001
                    last_error = f"repair failed: {type(e2).__name__}: {str(e2)[:200]}"
            continue

    # All candidates failed — emit diagnostic so we can see what the LLM produced
    if emit_fn and run_id:
        preview = text[:400].replace("\n", " ⏎ ").replace("  ", " ")
        emit_fn(
            run_id,
            "sub-agent-3",
            "ERROR",
            f"[{context}] JSON parse failed after {len(candidates)} candidate(s). "
            f"Last error: {last_error}. LLM output preview (first 400 chars): {preview}",
        )
    return None


def _repair_common_json_errors(text: str) -> str | None:
    """Character-level JSON hygiene — nothing shape-aware.

    Handles:
      - Trailing commas before `}` or `]`
      - JavaScript-style comments `//` and `/* */`
      - Smart quotes replaced with ASCII

    Structural shape normalization (action/command/why → step, or step →
    command inside a ValidationTest slot) lives in the Pydantic schemas
    themselves as @model_validator(mode='before') — see RemediationStep
    and ValidationTest in app/models.py. Keeping shape logic there means
    it applies wherever the schema is used (top-level or nested) with
    zero location tracking here.

    Returns None when nothing changed (short-circuit for the caller).
    """
    repaired = text
    # Strip line comments — but ONLY when they follow whitespace or a comma
    # (avoid mutilating URLs like "http://...")
    repaired = re.sub(r"(?m)(?<=[\s,\]{}])\s*//[^\n]*", "", repaired)
    # Strip block comments
    repaired = re.sub(r"/\*.*?\*/", "", repaired, flags=re.DOTALL)
    # Trailing commas: `,}` or `,]`
    repaired = re.sub(r",(\s*[}\]])", r"\1", repaired)
    # Smart quotes → ASCII
    repaired = repaired.replace("“", '"').replace("”", '"')
    repaired = repaired.replace("‘", "'").replace("’", "'")

    # A backslash that starts no JSON escape is a literal backslash the LLM
    # did not double (a Dockerfile's `\` line continuation, a regex). JSON
    # rejects the whole document for it; keep it as the literal it was.
    repaired = re.sub(
        r"\\(.)",
        lambda m: m.group(0) if m.group(1) in '"\\/bfnrtu' else "\\\\" + m.group(1),
        repaired,
        flags=re.DOTALL,
    )
    return repaired if repaired != text else None


def _candidate_json_slices(text: str) -> list[str]:
    """Yield plausible JSON substrings from `text`, cheapest first.

    Order:
      1. Text stripped of leading/trailing whitespace
      2. Content inside ```json ... ``` or ``` ... ``` fences
      3. First balanced { ... } block found (crude but effective)
    """
    slices: list[str] = []
    stripped = text.strip()
    if stripped:
        slices.append(stripped)

    # Fenced code blocks (```json or plain ```)
    for m in re.finditer(r"```(?:json)?\s*\n?(.*?)```", text, re.DOTALL):
        slices.append(m.group(1).strip())

    # First balanced {...} block — crude bracket counter
    start = text.find("{")
    if start != -1:
        depth = 0
        for i, ch in enumerate(text[start:], start=start):
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    slices.append(text[start : i + 1])
                    break
    return slices


# =============================================================================
# Post-parse depth check — force LLM to expand if it under-produced
# =============================================================================
def _distinct_hosts_fetched(messages: list[Any]) -> set[str]:
    """Scan the ToolMessage history for URLs the agent has read this run.
    Used both by the fetch-floor gate (below) and by the expansion prompt
    (so we can remind the LLM which sources it already has).
    """
    from urllib.parse import urlparse  # noqa: PLC0415

    hosts: set[str] = set()
    for m in messages:
        if isinstance(m, ToolMessage):
            content = m.content if isinstance(m.content, str) else ""
            for line in content.splitlines():
                if line.startswith("# URL:") or line.startswith("URL:"):
                    url = line.split(":", 1)[1].strip()
                    try:
                        h = urlparse(url).netloc.lower()
                        if h:
                            hosts.add(h)
                    except Exception:  # noqa: BLE001, S110 — malformed URL, ignore
                        pass
    return hosts


def _count_extractable_commands(parsed: LLMRemediationOutput) -> int:
    """How many CLI/code commands does the extractor find across all steps?

    Used by _maybe_expand_for_depth as a second trigger: if the LLM produced
    prose-only steps (no Command: block, no fenced code, no shell prompts),
    count is 0 and we force an expansion to fix the STEP FORMAT.
    """
    total = 0
    for pathway in parsed.pathways or []:
        for step in (pathway.remediation_steps or []) + (
            list(pathway.rollback_plan.steps) if pathway.rollback_plan else []
        ):
            text = getattr(step, "step", "") or ""
            total += len(_extract_commands(text))
    return total


def _maybe_expand_for_depth(
    parsed: LLMRemediationOutput,
    family: str | None,
    llm,
    messages: list[Any],
    run_id: str,
    emit_fn,
    budget: AgentBudget,
    source: str | None = None,
) -> LLMRemediationOutput:
    """Re-invoke LLM ONCE if the draft:
      (a) has any pathway below family minimum step count, OR
      (b) has zero extractable commands (all steps are pure prose)

    Both cases produce an unusable package — under-produced or unrunnable.
    Costs zero tool calls — uses only the message history already gathered.
    """
    if not parsed.pathways:
        return parsed
    # LOCAL knob (SA3_DISABLE_EXPANSION_RETRY=1) — skip the "expand to N steps"
    # re-invocation. Costs no tool calls but adds a full LLM round-trip (10-15s
    # + ~2k output tokens) per package. Turning it off accepts pathways as-is
    # even if they have <min_steps steps. Trigger B (zero-command drafts) still
    # forces expansion — those are genuinely unrunnable.
    import os as _os  # noqa: PLC0415

    if _os.getenv("SA3_DISABLE_EXPANSION_RETRY", "").lower() in ("1", "true", "yes"):
        if _count_extractable_commands(parsed) > 0:
            return parsed
        # else: fall through — zero-command drafts still need repair

    reasons: list[str] = []
    shortfalls: list[tuple[int, int]] = []

    # Trigger A — under-produced. Not for findings SA-4 judges with its own
    # re-scan: their fix shape is prescribed (backup, edit, verify) and the
    # re-scan is the proof, so padding the plan only adds steps that can fail.
    min_steps = _MIN_STEPS_BY_FAMILY.get(family or "") if family else None
    if min_steps and rescan_builder.is_supported(source or ""):
        min_steps = None
    if min_steps:
        for i, p in enumerate(parsed.pathways):
            n = len(p.remediation_steps or [])
            if n < min_steps:
                shortfalls.append((i, n))
        if shortfalls:
            reasons.append(f"pathway step-count shortfalls: {shortfalls} (need ≥{min_steps})")

    # Trigger B — no runnable commands (all steps are prose descriptions)
    total_commands = _count_extractable_commands(parsed)
    if total_commands == 0:
        reasons.append(
            "ZERO extractable commands across all steps — steps appear to be "
            "prose descriptions, missing the required Command: block. "
            "This makes the package UNRUNNABLE for production ops."
        )

    if not reasons:
        return parsed

    fetched_hosts = _distinct_hosts_fetched(messages)

    min_rollback = max(
        2, int((min_steps or len(parsed.pathways[0].remediation_steps or [1])) * 0.5)
    )
    target_steps = min_steps or max(6, len(parsed.pathways[0].remediation_steps or [6]))

    expand_msg_parts: list[str] = [
        "Your draft is INCOMPLETE and cannot ship. Problems detected:",
        *(f"  - {r}" for r in reasons),
        "",
        "Re-emit the FULL JSON (same finding/root_cause/impact) fixing ALL of:",
        f"  - remediation_steps: ≥ {target_steps} entries",
        f"  - rollback_plan.steps: ≥ {min_rollback} entries",
        "  - validation_tests: ≥ 3 entries",
        "  - test_scripts: ≥ 2 entries",
        "",
        "**CRITICAL — every remediation_steps entry AND every rollback.steps entry**",
        "**MUST contain a `Command:` block with paste-ready CLI, not prose.** Shape:",
        "",
        "  <Action — 1-2 sentence description>",
        "",
        "  Command:",
        "      <runnable CLI, code, or Terraform block with concrete values>",
        "",
        "  Why: <rationale grounded in the cited source_url>",
        "",
        "Example of what to emit (S3 lockdown backup):",
        "",
        "  Back up the current bucket policy so the change is reversible.",
        "",
        "  Command:",
        "      aws s3api get-bucket-policy --bucket vulnerable_bucket \\",
        "        --output json > vulnerable_bucket-policy-$(date +%Y%m%d).json",
        "",
        "  Why: The AWS S3 User Guide recommends capturing the pre-change policy",
        "  before running put-public-access-block so rollback is a single apply.",
        "",
        'Do NOT emit steps that are just descriptions (e.g. "Review current',
        'security group rules" without a Command: block).',
        "",
        f"Every source_url MUST be a URL you already fetched in this run "
        f"(hosts you have content for: {sorted(fetched_hosts) or '[none]'}). "
        f"Do NOT invent new URLs. Emit JSON only.",
    ]
    expand_msg = HumanMessage(content="\n".join(expand_msg_parts))

    # NOTE: We invoke the plain LLM here (NOT with_structured_output) because
    # LLMRemediationOutput contains `confidence_components: dict[str, Any]`
    # which OpenAI's strict JSON-schema mode rejects. The main agent loop
    # uses raw JSON parsing for the same reason — mirror that shape here.
    try:
        response = llm.invoke(messages + [expand_msg])
        text = _extract_text_content(response.content)
        expanded = _try_parse_final_answer(
            text,
            run_id=run_id,
            emit_fn=emit_fn,
            context="depth-retry",
        )
        if expanded is None:
            return parsed
    except Exception as e:  # noqa: BLE001
        emit_fn(
            run_id,
            "sub-agent-3",
            "ERROR",
            f"Retry expansion failed: {type(e).__name__}: {str(e)[:150]} — keeping original draft",
        )
        return parsed

    # Guard: only accept expansion when it actually improved things.
    improved = False
    for i, before in shortfalls:
        if i < len(expanded.pathways):
            after = len(expanded.pathways[i].remediation_steps or [])
            if after > before:
                improved = True
    commands_after = _count_extractable_commands(expanded)
    if total_commands == 0 and commands_after > 0:
        improved = True
    if not improved:
        return parsed
    return expanded


# =============================================================================
# Generic placeholder retry — resource-agnostic. Takes the verifier's flags
# (which use regex patterns that match any placeholder shape, not domain
# knowledge) and asks the LLM to either add a discovery command or drop
# the offending step. No hardcoded knowledge about KMS / VPC / IAM / any
# specific resource type — the LLM decides what discovery command fits.
# =============================================================================
def _maybe_expand_for_placeholders(
    parsed: LLMRemediationOutput,
    report: VerificationReport,
    llm,
    messages: list[Any],
    run_id: str,
    emit_fn,
) -> tuple[LLMRemediationOutput, VerificationReport]:
    """If the verifier flagged unfilled placeholders, re-invoke ONCE with
    the specific placeholders shown + generic remediation instruction.

    Cost: 0 tool calls (LLM only). After a successful retry, re-scans
    placeholder flags on the new output (regex-only, no web calls) and
    updates the report's placeholder_flags in place so downstream
    confidence scoring reflects the improvement.
    """
    if not report or not report.placeholder_flags:
        return parsed, report

    # Group flags by (step_num, pattern, match) so we don't repeat ourselves
    flag_lines: list[str] = []
    seen: set[tuple] = set()
    for f in report.placeholder_flags:
        key = (f.get("step_num"), f.get("pattern"), f.get("match"))
        if key in seen:
            continue
        seen.add(key)
        flag_lines.append(
            f"  - Step {f.get('step_num')}: placeholder {f.get('match')!r} ({f.get('pattern')})"
        )

    fetched_hosts = _distinct_hosts_fetched(messages)
    expand_msg = HumanMessage(
        content="\n".join(
            [
                "Your draft has UNFILLED PLACEHOLDERS in remediation commands. Every",
                "command in the output must be directly runnable by production ops.",
                "Placeholders like `<name>`, `{name}`, `YOUR_*`, `/path/to/...`, and",
                "`example.com` make steps unrunnable. Verifier flagged:",
                "",
                *flag_lines,
                "",
                "For EACH placeholder above, choose ONE fix — no other options:",
                "",
                "  (A) Add a NEW step IMMEDIATELY BEFORE the flagged step that runs",
                "      a discovery command to resolve the value at runtime, then",
                "      reference $(that_command) or the resolved variable in the",
                "      flagged step. Example pattern (adapt to the actual resource):",
                "",
                "          aws <service> describe-<resource> \\",
                "            --filters 'Name=<attr>,Values=<from-finding>' \\",
                "            --query '<Resources[0].Id>' --output text",
                "",
                "  (B) REMOVE the flagged step from remediation_steps if the value",
                "      truly cannot be derived and the step is optional. Prefer (A)",
                "      whenever a discovery command exists in the vendor CLI.",
                "",
                "Do NOT invent hardcoded IDs, ARNs, or account numbers. Do NOT",
                "leave the placeholder in place. Do NOT rename the placeholder to a",
                "different placeholder shape.",
                "",
                "Re-emit the FULL JSON (same finding/root_cause/impact + all other",
                "pathway fields) with placeholders replaced or steps removed. Every",
                f"source_url MUST be from the fetched hosts: {sorted(fetched_hosts) or '[none]'}.",
                "Emit JSON only.",
            ]
        )
    )

    try:
        response = llm.invoke(messages + [expand_msg])
        text = _extract_text_content(response.content)
        expanded = _try_parse_final_answer(
            text,
            run_id=run_id,
            emit_fn=emit_fn,
            context="placeholder-retry",
        )
        if expanded is None:
            return parsed, report
    except Exception as e:  # noqa: BLE001
        emit_fn(
            run_id,
            "sub-agent-3",
            "ERROR",
            f"Placeholder retry failed: {type(e).__name__}: {str(e)[:150]} — "
            "keeping original draft",
        )
        return parsed, report

    # Re-scan the new output for placeholders (regex only, no web calls).
    # Only accept the retry if it strictly reduced the placeholder count.
    new_flags = scan_placeholder_flags(expanded)
    before = len(report.placeholder_flags)
    after = len(new_flags)
    if after < before:
        report.placeholder_flags = new_flags
        return expanded, report

    return parsed, report


# =============================================================================
# Fetch-floor gate — refuse LLM's premature "I'm done" if we haven't done
# enough research for the family. Injects a HumanMessage nudge and loops.
# =============================================================================
def _fetch_floor_ok(family: str | None, budget: AgentBudget) -> tuple[bool, int, int]:
    """Return (allowed_to_finish, fetches_done, fetches_required)."""
    required = _MIN_FETCHES_BY_FAMILY.get(family or "", 2) if family else 2
    done = budget.by_tool.get("url_fetch", 0)
    return (done >= required, done, required)


# =============================================================================
# Main entry point
# =============================================================================
def run_agentic_planner(
    issue: dict,
    asset: dict,
    family: str,
    *,
    run_id: str,
    sb_pub,
    emit_fn,
) -> AgentResult:
    """Run the agentic Sub-Agent 3 for one finding.

    Args:
        issue: full canonical issue row
        asset: resolved asset context (or {} if unattributed)
        family: pre-classified family (public_exposure / injection / ...)
        run_id: agent_run_id for trace correlation
        sb_pub: supabase client for reading prompt_db (public schema)
        emit_fn: trace emitter (emit_trace for real, emit_trace_demo for demo)

    Returns:
        LLMRemediationOutput on success. None when agent fails and caller
        should fall back to hybrid pattern-based planner.
    """
    # Route through the SA-3 master prompt router — picks a specialized
    # prompt for (issue.source, family) when one exists, otherwise falls
    # back to the generic sub-agent-3 v2.0 agentic prompt. This is what
    # enables per-tool + per-family prompt specialization without touching
    # the agent's execution logic (tools, budget, verification).
    from .prompt_router import load_sa3_prompt, describe_selected_prompt  # noqa: PLC0415

    issue_source = (issue.get("source") or "").strip() if isinstance(issue, dict) else ""
    try:
        prompt_row = load_sa3_prompt(
            sb_pub,
            source=issue_source,
            family=family,
            default_version="v2.0",
        )
    except Exception as e:  # noqa: BLE001
        emit_fn(
            run_id,
            "sub-agent-3",
            "ERROR",
            f"Failed to load agent prompt via router: {type(e).__name__}: {str(e)[:400]}",
        )
        return None

    params = prompt_row.get("parameters") or {}
    max_iterations = int(params.get("agent_max_iterations", 12))
    temperature = float(params.get("temperature", 0.2))
    max_tokens = int(params.get("max_tokens", 6000))
    model = prompt_row["model"]

    budget = AgentBudget()
    tools = _make_tools(budget, run_id, emit_fn)

    # Trace shows which prompt actually ran — makes it obvious in the UI
    # when a specialized prompt kicks in vs the generic fallback.
    describe_selected_prompt(prompt_row, issue_source, family)

    # Build the initial context: issue + asset + family passed as JSON.
    # Per-file batch context (attached by planner_demo._plan_and_enrich_batch)
    # is surfaced as `additional_findings` + `covered_issue_ids` so SA-3
    # composes ONE package covering every finding in the file group.
    user_payload = {
        "issue": issue,
        "asset": asset,
        "family": family,
    }

    # Hint the LLM with the scanner's OWN authoritative fix version(s) when
    # the raw finding carries one. Scanners like Trivy/OSV/Snyk/GitHub
    # Advisory Database all publish the exact patched version(s) they
    # consider "fixed" for a given CVE. Without this hint the LLM guesses
    # (from CVE advisory research → often picks a version that doesn't
    # satisfy the scanner's DB) → rescan still flags the CVE → rollback.
    # With this hint the LLM picks a version the scanner will accept.
    # Generic — checks the common field names across scanner shapes; no
    # scanner-specific branching.
    _raw_for_hint = issue.get("source_raw") or issue.get("raw") or {}
    if isinstance(_raw_for_hint, dict):
        _fix_hint = (
            _raw_for_hint.get("FixedVersion")  # Trivy (any subcommand)
            or _raw_for_hint.get("fixed_version")  # OSV, some Snyk shapes
            or _raw_for_hint.get("patchedVersions")  # Snyk vulnDB
            or _raw_for_hint.get("patched_versions")  # GitHub Advisory DB
            or (_raw_for_hint.get("Vulnerability") or {}).get("FixedVersion")  # Trivy nested
        )
        if _fix_hint:
            user_payload["hint_fix_version"] = str(_fix_hint)

    _batch_related = issue.get("_batch_related_findings")
    _batch_covered = issue.get("_batch_covered_ids")
    if _batch_related:
        user_payload["additional_findings"] = _batch_related
        user_payload["covered_issue_ids"] = _batch_covered
        user_payload["batch_mode"] = True
        # Strip internal markers from the copy that goes to the LLM so they
        # don't leak into the prompt as fake metadata.
        user_payload["issue"] = {k: v for k, v in issue.items() if not k.startswith("_batch_")}

        # Build an EXPLICIT numbered task list. The LLM historically glosses
        # over `additional_findings` (JSON-shaped, easy to skim past) and
        # produces edits for just the primary. This enumeration names each
        # finding by number + check_id + resource so it's impossible to miss.
        # Master's honest-counting pass will report any un-emitted finding as
        # UNADDRESSED — so under-emitting no longer inflates the fixed count.
        def _finding_short(iss: dict) -> tuple[str, str]:
            _raw = iss.get("source_raw") or {}
            _check = (
                _raw.get("check_id")
                or _raw.get("rule_id")
                or iss.get("source_vuln_id")
                or "unknown"
            )
            _res = (
                _raw.get("resource")
                or _raw.get("path")
                or iss.get("resource_label")
                or iss.get("file_path")
                or "unknown"
            )
            return str(_check), str(_res)

        _task_list_lines = [
            f"HARD BATCHING RULE — this package covers {len(_batch_covered)} DISTINCT findings.",
            "Address each numbered finding below with its own edit, and emit one",
            "validation_test per distinct check_id using rescan_command. SA-4 re-scans",
            "every finding itself; a finding without a landed edit is reported as not fixed.",
            "",
            "Findings to fix:",
        ]
        _primary_check, _primary_res = _finding_short(user_payload["issue"])
        _task_list_lines.append(
            f"  1. [primary]  issue_id={user_payload['issue'].get('id')}  check_id={_primary_check}  resource={_primary_res}"
        )
        for _i, _rel in enumerate(_batch_related, start=2):
            _rc, _rr = _finding_short(_rel)
            _task_list_lines.append(
                f"  {_i}. issue_id={_rel.get('id')}  check_id={_rc}  resource={_rr}"
            )
        user_payload["batch_task_list"] = "\n".join(_task_list_lines)

    # (manifest path, package, [(vulnerability id, fixed version)]) for the plan check.
    _package_vulns: tuple[str, str, list[tuple[str, str]]] | None = None
    # (Dockerfile path, {package: versions apt offers}, archive source lines) for the plan check.
    _apt_available: tuple[str, dict[str, list[str]], list[str]] | None = None
    # (Dockerfile path, [every package in the image carrying the CVE]) for the plan check.
    _cve_packages: tuple[str, list[str]] | None = None
    # (Dockerfile path, the image's Python version) for the pip install check.
    _pip_env: tuple[str, str] | None = None
    # --- Execution context injection ---
    # Tells the agent WHERE and HOW the fix should be applied (container image
    # vs host vs IaC). The generic v2.0 prompt already handles os_vulnerability
    # but without this context it defaults to host apt-get. This steers it
    # toward Dockerfile-edit + docker-build for container-image findings, or
    # host apt-get for trivy-os findings. Scalable: any scanner in the same
    # category gets the same context automatically.
    source = (issue.get("source") or "").lower()
    if "trivy-image" in source or "snyk-container" in source or "grype-image" in source:
        # Paths come from connection_registry (set upstream by planner_demo);
        # the fix shape follows from the Dockerfile and the scanner's facts.
        _facts = _scanner_finding_facts(sb_pub, issue)
        _pkgs = _image_cve_packages(issue)
        if _pkgs:
            _facts = {**(_facts or {}), "packages_with_this_cve": _pkgs}
            if issue.get("file_path"):
                _cve_packages = (
                    issue["file_path"],
                    sorted({p.split(" ", 1)[0] for p in _pkgs if p.strip()}),
                )
        if ((_facts or {}).get("package_type") or "").lower() in _APT_PKG_TYPES:
            _names = [(_facts or {}).get("package") or ""] + [
                p.split(" ", 1)[0] for p in (_pkgs or [])
            ]
            _apt = _image_apt_versions(issue, _names)
            if _apt:
                _avail, _archive = _apt
                _facts = {**(_facts or {}), "apt_versions_available": _avail}
                if _archive:
                    _facts["apt_repositories"] = (
                        "The image's configured apt sources no longer exist (an end-of-life "
                        "release; apt-get update fails with 'does not have a Release file'). "
                        "Its packages, including the versions in apt_versions_available, are "
                        "published only in the release's archive: "
                        + " | ".join(_archive)
                        + ". An apt upgrade in the Dockerfile must REPLACE the configured sources "
                        "with these (overwrite /etc/apt/sources.list, and remove any other list "
                        "in /etc/apt/sources.list.d/ that points at the old mirrors): apt-get "
                        "update fails while ANY configured source is gone, so adding a list next "
                        "to the dead ones does not work. Pass -o Acquire::Check-Valid-Until=false "
                        "(archived releases are not re-signed). Or move the base image to a "
                        "supported release."
                    )
                if issue.get("file_path"):
                    _apt_available = (issue["file_path"], _avail, _archive)
        if is_language_package_type((_facts or {}).get("package_type")):
            _open = _image_package_open_vulns(issue, _facts)
            if _open:
                _facts = {
                    **(_facts or {}),
                    "open_findings_same_package": [
                        f"{v.vuln_id}: installed {v.installed_version}, fixed in "
                        f"{v.fixed_version or 'no published fix'}"
                        for v in _open
                    ],
                }
                if is_pep440_package_type(_facts.get("package_type")) and issue.get("file_path"):
                    _needed = _release_fixing_all(_facts["package"], _open)
                    if _needed:
                        _facts["release_fixing_all_open_findings"] = _needed
                    _py = _image_python_version(issue)
                    if _py:
                        _facts["image_python_version"] = _py
                        _facts["installability"] = (
                            "Each release you pin must install on this image: its "
                            "Requires-Python must admit image_python_version, and its "
                            "dependencies must fit the Dockerfile's other pins (raise those "
                            "too when needed). If no release that fixes this CVE supports "
                            "the image's Python, the base image (FROM) must move to a newer "
                            "Python."
                        )
                        _pip_env = (issue["file_path"], _py)
                    # Pins in the Dockerfile's pip install use PEP 440, like a
                    # requirements file: the plan check compares them.
                    _package_vulns = (
                        issue["file_path"],
                        _facts["package"],
                        [(v.vuln_id, v.fixed_version) for v in _open],
                    )
        user_payload["execution_context"] = container_image_execution_context(issue, _facts)
        emit_fn(
            run_id,
            "sub-agent-3",
            "MESSAGE",
            "🧾 Scanner facts for SA-3: "
            + (
                ", ".join(f"{k}={v}" for k, v in _facts.items() if k != "vendor_advisories")
                if _facts
                else "none recorded (planning from the Dockerfile only)"
            ),
        )
    elif "trivy-os" in source or "tenable" in source or "qualys" in source or "rapid7" in source:
        user_payload["execution_context"] = {
            "target_type": "host_os",
            "fix_approach": (
                "Run apt-get update && apt-get install --only-upgrade <pkg> -y directly on the host. "
                "NEVER pin to a specific version (apt-get install <pkg>=<version>) — public Ubuntu/Debian "
                "repos only serve the LATEST point release and historical versions are removed. Always use: "
                "apt-get install --only-upgrade <pkg> -y (upgrades to latest available, which includes all "
                "prior security fixes). This is how AWS SSM Patch Manager, Ansible, and all enterprise "
                "patch tools operate."
            ),
            "verification_approach": (
                "After the upgrade, verify the installed version is GREATER than the vulnerable version "
                "using: dpkg -l <pkg> | grep <pkg>. Do NOT check for an exact target version — just "
                "confirm the version number is higher than the one reported in the finding."
            ),
            "rescan_command": "trivy rootfs / --scanners vuln --severity HIGH,CRITICAL --format json",
            "rescan_target": "/ (the host root filesystem)",
            "validation_guidance": (
                "IMPORTANT: The re-scan must check for the ABSENCE of the SPECIFIC CVE being fixed, "
                "NOT for zero total vulnerabilities. The host has many packages with other CVEs. "
                "Use: trivy rootfs / --format json 2>&1 | grep -c '<CVE_ID>' || true "
                "with expected='0'. The '|| true' is CRITICAL because grep -c returns exit 1 when "
                "the count is 0 (the desired outcome), which would otherwise fail the step."
            ),
            "remediation_steps_rules": (
                "Do NOT put the re-scan/validation command in remediation_steps. "
                "remediation_steps should contain ONLY actionable fix commands: "
                "1. apt-get update, 2. apt-get install --only-upgrade <pkg> -y, "
                "3. dpkg -l <pkg> (version verification). "
                "The re-scan belongs EXCLUSIVELY in validation_tests with is_rescan=true."
            ),
            "reboot_policy": (
                "Do NOT include 'sudo reboot' unless the CVE is in a KERNEL package "
                "(linux-image-*, linux-headers-*), libc6, or systemd. Userspace packages "
                "(apparmor, apport, openssl, curl, etc.) do NOT require a reboot — the fix "
                "takes effect immediately or on next service restart."
            ),
            "prohibited_commands": [
                "sudo reboot (unless kernel/libc/systemd CVE)",
                "docker build",
                "terraform",
                "apt-get install <pkg>=<specific_version> (never pin versions against public repos)",
                "grep -c without || true (grep returns exit 1 on zero matches)",
            ],
        }
    elif "trivy-fs" in source or "snyk-appsec" in source or "dependabot" in source:
        _facts = _scanner_finding_facts(sb_pub, issue)
        _open = _package_open_vulns(issue, _facts)
        if _open:
            _facts = {
                **(_facts or {}),
                "open_findings_same_package": [
                    f"{v.vuln_id}: installed {v.installed_version}, fixed in "
                    f"{v.fixed_version or 'no published fix'}"
                    for v in _open
                ],
            }
            _package_vulns = (
                issue.get("file_path"),
                _facts["package"],
                [(v.vuln_id, v.fixed_version) for v in _open],
            )
        user_payload["execution_context"] = dependency_manifest_execution_context(issue, _facts)
        emit_fn(
            run_id,
            "sub-agent-3",
            "MESSAGE",
            "🧾 Scanner facts for SA-3: "
            + (
                ", ".join(f"{k}={v}" for k, v in _facts.items() if k != "vendor_advisories")
                if _facts
                else "none recorded (planning from the manifest only)"
            ),
        )
    elif "serverless" in source:
        user_payload["execution_context"] = serverless_execution_context(issue)
    elif "semgrep" in source or "bandit" in source or "sonarqube" in source or "gosec" in source:
        user_payload["execution_context"] = source_code_execution_context(issue)

    _ground_truth_text: str | None = None

    # --- Pre-fetch target file content into turn-1 context (GROUND TRUTH) ---
    # Toggle: SA3_DISABLE_FILE_FETCH=true to skip (falls back to legacy blind
    # generation). Default = enabled. Reads the exact file the fix will edit
    # via SSM so the LLM composes edits against real bytes, not guesses.
    # Any-scanner: works for main.tf, Dockerfile, app.py, sshd_config, etc.
    # Zero env-specific knowledge — SSM cat + inject as data section.
    file_ctx_msg: list[Any] = []
    import os as _os  # noqa: PLC0415

    if _os.getenv("SA3_DISABLE_FILE_FETCH", "").lower() not in ("1", "true", "yes"):
        file_path_hint = (
            user_payload.get("issue", {}).get("file_path")
            if isinstance(user_payload, dict)
            else None
        )
        if not file_path_hint:
            # Fall back to raw finding + working_dir composition
            _wd = (
                user_payload.get("issue", {}).get("working_directory")
                if isinstance(user_payload, dict)
                else None
            )
            _fp = (
                user_payload.get("issue", {}).get("file_path")
                if isinstance(user_payload, dict)
                else None
            )
            file_path_hint = _fp or (_wd + "/main.tf" if _wd else None)
        if file_path_hint and isinstance(file_path_hint, str) and file_path_hint.startswith("/"):
            try:
                from .tools.file_fetch import fetch_file  # noqa: PLC0415

                prefetch = fetch_file(
                    file_path_hint,
                    budget,
                    # The box SA-4 will fix (falls back to FIXER_ENV2_INSTANCE_ID).
                    target_instance_id=_fix_target_instance(issue_source),
                    run_id=run_id,
                    emit_fn=emit_fn,
                )
                if prefetch.get("exists") and prefetch.get("content"):
                    content = prefetch["content"]
                    _ground_truth_text = None if prefetch.get("truncated") else content
                    trunc_note = " (TRUNCATED)" if prefetch.get("truncated") else ""
                    file_ctx_msg = [
                        HumanMessage(
                            content=(
                                f"# GROUND TRUTH — actual current content of {file_path_hint}{trunc_note}\n"
                                f"# When generating any edit / sed / grep / regex, use the EXACT SYNTAX below.\n"
                                f"# Web sources are for concept understanding only — this file is authoritative.\n\n"
                                f"{content}"
                            )
                        )
                    ]
                    emit_fn(
                        run_id,
                        "sub-agent-3",
                        "MESSAGE",
                        f"📄 Ground truth: read {file_path_hint} from the fix target "
                        f"({prefetch.get('content_length', 0)} chars{trunc_note})",
                    )
                else:
                    emit_fn(
                        run_id,
                        "sub-agent-3",
                        "MESSAGE",
                        f"⚠ Ground truth: {file_path_hint} not found on the fix target — "
                        "planning without the file's content",
                    )
            except Exception as _fe:  # noqa: BLE001
                emit_fn(
                    run_id,
                    "sub-agent-3",
                    "MESSAGE",
                    f"⚠ Ground truth: could not read {file_path_hint} "
                    f"({type(_fe).__name__}: {str(_fe)[:150]}) — planning without it",
                )

    _ground_truth_map = (
        {file_path_hint: _ground_truth_text}
        if _ground_truth_text is not None and isinstance(file_path_hint, str)
        else None
    )

    _judged_code: tuple[str, list[tuple[int, int]]] | None = None

    # Semgrep-based scanners: tell SA-3 the scope SA-4 will judge (this finding's
    # own code, or every match of the rule when the file differs from the scan).
    # Information only — how to fix it is SA-3's call; SA-4 judges the result.
    if rescan_builder.supports_fingerprints(source) and isinstance(
        user_payload.get("execution_context"), dict
    ):
        _scope = _judging_scope(sb_pub, issue)
        if _scope == ("finding", []):
            # Identified by fingerprint: find that code in the file SA-3 plans
            # from, so the plan targets this finding and not a sibling match.
            _loc = _locate_by_fingerprint(sb_pub, issue, _ground_truth_text)
            if _loc:
                _scope = ("located", [_loc])
                emit_fn(
                    run_id,
                    "sub-agent-3",
                    "MESSAGE",
                    f"🎯 Judging scope: SA-4 identifies this finding by its code — found at "
                    f"line(s) {_loc[0]}-{_loc[1]} of {issue.get('file_path')}; SA-3 is asked to "
                    "change those lines",
                )
        _target = _judging_scope_note(_scope, issue, _ground_truth_text)
        if _target:
            user_payload["execution_context"]["target_lines"] = _target
        _judged_code = _judged_code_for(_scope, issue)
        if _scope is None:
            emit_fn(
                run_id,
                "sub-agent-3",
                "MESSAGE",
                "⚠ Judging scope: could not be determined in advance (scan unavailable) — "
                "SA-3 is told SA-4 may judge the whole rule",
            )
        if _scope and _scope[0] in ("whole_rule", "batch") and _scope[1]:
            # The generic note says other findings do not block the fix; under
            # whole-rule judging the other matches of THIS rule do.
            user_payload["execution_context"]["rescan_filter_note"] = _authoritative_rescan_note(
                "rule_id", whole_rule=True
            )
            _why = (
                "this package covers every finding of the rule in the file"
                if _scope[0] == "batch"
                else "differs from the scanned state"
            )
            emit_fn(
                run_id,
                "sub-agent-3",
                "MESSAGE",
                f"🎯 Judging scope: {issue.get('file_path')} {_why} — "
                f"SA-4 will judge the whole rule, so SA-3 is asked to fix all "
                f"{len(_scope[1])} match(es) at lines {[a for a, _b in _scope[1]]}",
            )

    # --- Knowledge Base injection (few-shot from proven fixes) ---
    kb_context_msg: list[Any] = []
    try:
        from .kb_retrieval import retrieve_examples, format_examples_for_agentic_prompt  # noqa: PLC0415
        from ...db import supabase_admin  # noqa: PLC0415

        sb_pub = supabase_admin()
        check_id = (
            issue.get("source_vuln_id")
            or issue.get("cve_id")
            or (issue.get("source_raw") or {}).get("check_id")
        )
        kb_examples = retrieve_examples(
            sb_pub, check_id=check_id, family=family, source=issue.get("source")
        )
        if kb_examples:
            kb_text = format_examples_for_agentic_prompt(kb_examples)
            if kb_text:
                kb_context_msg = [HumanMessage(content=kb_text)]
    except Exception:  # noqa: BLE001, S110
        pass  # KB retrieval is best-effort

    messages: list[Any] = [
        SystemMessage(content=prompt_row["prompt_text"]),
        *kb_context_msg,
        *file_ctx_msg,
        HumanMessage(content=json.dumps(user_payload, default=str)),
    ]

    llm = get_chat_llm(
        run_id=run_id,
        agent="sub-agent-3",
        model=model,
        temperature=temperature,
        max_tokens=max_tokens,
        emit_fn=emit_fn,
    )
    llm_with_tools = llm.bind_tools(tools)

    # =========================================================================
    # The agent loop: LLM → maybe tool calls → observations → repeat
    # =========================================================================
    # `family` captured for the verifier below (both direct + synth paths need it)
    _family_for_verify = family

    for iteration in range(max_iterations):
        try:
            response: AIMessage = llm_with_tools.invoke(messages)  # type: ignore[assignment]
        except Exception as e:  # noqa: BLE001
            emit_fn(
                run_id,
                "sub-agent-3",
                "ERROR",
                f"LLM call failed at iteration {iteration + 1}: {type(e).__name__}: {str(e)[:200]}",
            )
            return None

        messages.append(response)

        tool_calls = getattr(response, "tool_calls", None) or []
        if not tool_calls:
            # Model didn't request tools — wants to finish. Gate on fetch floor.
            floor_ok, done, required = _fetch_floor_ok(family, budget)
            budget_remaining = budget.max_calls - budget.call_count
            can_afford_more = budget_remaining > _RESERVE_CALLS_FOR_VERIFICATION

            if not floor_ok and can_afford_more and iteration < max_iterations - 2:
                # PUSH BACK — research floor not met. Force more fetching.
                messages.append(
                    HumanMessage(
                        content=(
                            f"You've only called url_fetch {done} time(s). Family "
                            f"'{family}' requires content from AT LEAST {required} distinct "
                            f"authoritative sources before you may synthesize a package "
                            f"a production ops team can trust.\n\n"
                            f"Continue researching NOW: call web_search for an angle you "
                            f"haven't explored (a different vendor's docs, CIS Benchmark, "
                            f"MITRE ATT&CK/CWE, or the OS/language-ecosystem security "
                            f"advisory) and url_fetch a Tier-1/2 result. Do not emit JSON "
                            f"until you have ≥ {required} url_fetch calls of substantive "
                            f"(non-EMPTY, non-THIN) content. Marketplace / product / "
                            f"pricing / console pages do NOT count."
                        )
                    )
                )
                continue  # LLM will now do more research

            # Floor met OR budget nearly out — accept the finish attempt
            final_text = response.content or ""
            parsed = _try_parse_final_answer(
                _extract_text_content(final_text),
                run_id=run_id,
                emit_fn=emit_fn,
                context="loop-final",
            )
            if parsed is not None:
                # Depth retry: expand pathways that fell short of family minimum
                parsed = _maybe_expand_for_depth(
                    parsed,
                    family,
                    llm,
                    messages,
                    run_id,
                    emit_fn,
                    budget,
                    source=issue_source,
                )
                # Deterministic defects first, so the safety pass below sees
                # the plan that will actually be dispatched.
                parsed = _maybe_correct_execution_defects(
                    parsed,
                    llm,
                    messages,
                    run_id,
                    emit_fn,
                    _ground_truth_map,
                    _judged_code,
                    package_vulns=_package_vulns,
                    apt_available=_apt_available,
                    cve_packages=_cve_packages,
                    pip_env=_pip_env,
                )
                # Enterprise safety: cross-source consensus + destructive scan
                report = verify_output(
                    parsed, budget=budget, run_id=run_id, emit_fn=emit_fn, family=family
                )
                # Generic placeholder retry — LLM decides discovery cmd vs drop
                parsed, report = _maybe_expand_for_placeholders(
                    parsed,
                    report,
                    llm,
                    messages,
                    run_id,
                    emit_fn,
                )
                return (parsed, report)
            # Fall through to synthesis backup below
            return _synthesize_backup(
                llm,
                messages,
                run_id,
                emit_fn,
                budget,
                family,
                source=issue_source,
                ground_truth=_ground_truth_map,
                judged_code=_judged_code,
                package_vulns=_package_vulns,
                apt_available=_apt_available,
                cve_packages=_cve_packages,
                pip_env=_pip_env,
            )

        # Execute each tool call
        budget_exhausted = False
        for tc in tool_calls:
            tool_name = tc["name"]
            tool_args = tc.get("args", {}) or {}
            tool_call_id = tc["id"]

            selected_tool = next((t for t in tools if t.name == tool_name), None)
            if selected_tool is None:
                messages.append(
                    ToolMessage(
                        content=f"Error: unknown tool '{tool_name}'",
                        tool_call_id=tool_call_id,
                    )
                )
                continue

            try:
                observation = selected_tool.invoke(tool_args)
                messages.append(ToolMessage(content=str(observation), tool_call_id=tool_call_id))
            except RuntimeError as e:
                # Budget cap or tool-level failure — tell the LLM so it can adapt.
                err_msg = str(e)
                messages.append(
                    ToolMessage(
                        content=f"Tool error: {err_msg}",
                        tool_call_id=tool_call_id,
                    )
                )
                if "cap" in err_msg.lower() or "denied" in err_msg.lower():
                    budget_exhausted = True

        if budget_exhausted:
            return _synthesize_backup(
                llm,
                messages,
                run_id,
                emit_fn,
                budget,
                _family_for_verify,
                source=issue_source,
                ground_truth=_ground_truth_map,
                judged_code=_judged_code,
                package_vulns=_package_vulns,
                apt_available=_apt_available,
                cve_packages=_cve_packages,
                pip_env=_pip_env,
            )

    # Loop exhausted without a final answer — force synthesis
    return _synthesize_backup(
        llm,
        messages,
        run_id,
        emit_fn,
        budget,
        _family_for_verify,
        source=issue_source,
        ground_truth=_ground_truth_map,
        judged_code=_judged_code,
        package_vulns=_package_vulns,
        apt_available=_apt_available,
        cve_packages=_cve_packages,
        pip_env=_pip_env,
    )


# =============================================================================
# Execution-defect correction — deterministic checks against the ground truth
# =============================================================================
def _maybe_correct_execution_defects(
    parsed: LLMRemediationOutput,
    llm,
    messages: list[Any],
    run_id: str,
    emit_fn,
    ground_truth: dict[str, str] | None,
    judged_code: tuple[str, list[tuple[int, int]]] | None = None,
    package_vulns: tuple[str, str, list[tuple[str, str]]] | None = None,
    apt_available: tuple[str, dict[str, list[str]], list[str]] | None = None,
    cve_packages: tuple[str, list[str]] | None = None,
    pip_env: tuple[str, str] | None = None,
) -> LLMRemediationOutput:
    """Ask SA-3 once to correct defects that make the plan fail before it is judged.

    Like a compiler error: an unparseable #EDIT_FILE, an old_text that is not
    in the file, or new code using a name the file never imports are facts
    about the plan checked against the file SA-3 planned from. SA-3 is told
    exactly what is wrong and nothing about how to pass; SA-4 still judges
    the result. The correction is kept only if it has fewer defects.
    """
    from .plan_validators import (  # noqa: PLC0415
        applicable_edit_count,
        edit_step_count,
        execution_defects,
    )

    if not parsed.pathways:
        return parsed

    def _check(plan) -> tuple[list[str], int, int] | None:
        if not plan.pathways:
            return None
        k = min(
            max(int(getattr(plan, "recommended_pathway_index", 0) or 0), 0), len(plan.pathways) - 1
        )
        try:
            pw = plan.pathways[k]
            return (
                execution_defects(
                    pw,
                    ground_truth,
                    judged_code,
                    package_vulns,
                    apt_available,
                    cve_packages,
                    pip_env,
                ),
                applicable_edit_count(pw, ground_truth),
                edit_step_count(pw),
            )
        except Exception as e:  # noqa: BLE001 — a checker bug must not discard a plan
            emit_fn(
                run_id,
                "sub-agent-3",
                "ERROR",
                f"Plan check crashed ({type(e).__name__}: {str(e)[:150]}) — keeping the draft "
                "unchecked; SA-4 will judge it as is",
            )
            return None

    draft_check = _check(parsed)
    if draft_check is None or not draft_check[0]:
        return parsed
    defects, draft_edits, draft_attempts = draft_check
    emit_fn(
        run_id,
        "sub-agent-3",
        "MESSAGE",
        f"🔧 Plan check: {len(defects)} defect(s) would make the plan fail before it is "
        f"judged — asking SA-3 once to correct them: {'; '.join(d[:500] for d in defects[:3])}",
    )
    ask = HumanMessage(
        content=(
            "Your plan cannot work as written. Deterministic checks against the GROUND TRUTH "
            "file found these defects in the recommended pathway:\n"
            + "\n".join(f"  - {d}" for d in defects)
            + "\n\nRe-emit the FULL JSON with exactly these defects corrected. Write every "
            "#EDIT_FILE / #VERIFY_ABSENT in the block form:\n"
            + _EDIT_BLOCK_SPEC
            + _VERIFY_BLOCK_SPEC
            + "The SEARCH text must be copied verbatim from the file and match exactly once; "
            "every module or name the new code uses must be imported or defined in the file; "
            "the code the defects name as judged must actually be changed. "
            "Keep the rest of the plan as it is; adding or extending #EDIT_FILE steps is "
            "allowed where a defect requires it. Emit JSON only.\n\n"
            f"Your draft:\n{parsed.model_dump_json()}"
        )
    )
    try:
        response = llm.invoke(messages + [ask])
        fixed = _try_parse_final_answer(
            _extract_text_content(response.content),
            run_id=run_id,
            emit_fn=emit_fn,
            context="defect-correction",
        )
    except Exception as e:  # noqa: BLE001
        emit_fn(
            run_id,
            "sub-agent-3",
            "ERROR",
            f"Defect correction failed: {type(e).__name__}: {str(e)[:150]} — keeping the draft",
        )
        return parsed
    fixed_check = _check(fixed) if fixed is not None else None
    if fixed_check is None:
        return parsed
    remaining, fixed_edits, _ = fixed_check
    # Fewer defects is not enough on its own: deleting a broken edit "removes"
    # its defect too. The correction must also keep at least as many edits
    # that actually change the file (and at least one when the draft attempted any).
    if len(remaining) >= len(defects) or fixed_edits < max(draft_edits, 1 if draft_attempts else 0):
        emit_fn(
            run_id,
            "sub-agent-3",
            "MESSAGE",
            f"🔧 Plan check: correction not accepted ({len(remaining)} defect(s) left, "
            f"{fixed_edits} applicable edit(s) vs {draft_edits} in the draft) — keeping the "
            "draft; SA-4 will judge it as is"
            + (f". Left: {'; '.join(d[:700] for d in remaining[:3])}" if remaining else ""),
        )
        return parsed
    emit_fn(
        run_id,
        "sub-agent-3",
        "MESSAGE",
        f"🔧 Plan check: corrected ({len(defects)} → {len(remaining)} defect(s))",
    )
    return fixed


# =============================================================================
# Synthesis backup — used when agent doesn't emit valid JSON in the loop
# =============================================================================
def _synthesize_backup(
    llm,
    messages: list[Any],
    run_id: str,
    emit_fn,
    budget: AgentBudget,
    family: str | None = None,
    source: str | None = None,
    ground_truth: dict[str, str] | None = None,
    judged_code: tuple[str, list[tuple[int, int]]] | None = None,
    package_vulns: tuple[str, str, list[tuple[str, str]]] | None = None,
    apt_available: tuple[str, dict[str, list[str]], list[str]] | None = None,
    cve_packages: tuple[str, list[str]] | None = None,
    pip_env: tuple[str, str] | None = None,
) -> AgentResult:
    """Ask the LLM to produce ONLY the JSON output, using structured_output
    to force schema compliance. Uses the message history for context —
    everything the agent has already learned from tools carries over.
    """
    # NOTE: same schema-strict caveat as _maybe_expand_for_depth — use raw
    # invoke + JSON parse instead of with_structured_output, because
    # LLMRemediationOutput has dict[str, Any] fields OpenAI strict rejects.
    try:
        synth_messages = messages + [
            HumanMessage(
                content=(
                    "Now produce the final RemediationPackage as a single JSON object "
                    "matching the schema in the system prompt. Every source_url MUST be "
                    "one of the URLs you called url_fetch on during this run. No prose, "
                    "just the JSON."
                )
            )
        ]
        response = llm.invoke(synth_messages)
        text = _extract_text_content(response.content)
        result = _try_parse_final_answer(
            text,
            run_id=run_id,
            emit_fn=emit_fn,
            context="synthesis-backup",
        )
        if result is None:
            # Claude-only repair-retry: Sonnet sometimes produces JSON that
            # parses but fails Pydantic validation. One extra round-trip with
            # the actual validation error in the prompt lets the model fix the
            # specific field it got wrong. Gated by model name so OpenAI /
            # Gemini paths are untouched. Costs ≈ $0.015 per repair attempt.
            model_name = str(getattr(llm, "model", "")).lower()
            if "claude" in model_name:
                try:
                    LLMRemediationOutput.model_validate_json(text.strip())
                    validation_err = "(no validation error — JSON parse failed instead)"
                except Exception as ve:  # noqa: BLE001
                    validation_err = f"{type(ve).__name__}: {str(ve)[:600]}"
                repair_messages = synth_messages + [
                    response,
                    HumanMessage(
                        content=(
                            "Your previous JSON failed schema validation with the "
                            f"following error:\n\n{validation_err}\n\n"
                            "Produce the RemediationPackage JSON again, correcting ONLY "
                            "the fields the error points to. Keep every other field "
                            "exactly as before. Output ONLY the JSON object, no prose."
                        )
                    ),
                ]
                try:
                    repair_response = llm.invoke(repair_messages)
                    repair_text = _extract_text_content(repair_response.content)
                    result = _try_parse_final_answer(
                        repair_text,
                        run_id=run_id,
                        emit_fn=emit_fn,
                        context="synthesis-repair",
                    )
                    if result is not None:
                        emit_fn(
                            run_id,
                            "sub-agent-3",
                            "INFO",
                            "Claude repair-retry succeeded after synthesis-backup failed",
                        )
                except Exception as e:  # noqa: BLE001
                    emit_fn(
                        run_id,
                        "sub-agent-3",
                        "ERROR",
                        f"Claude repair-retry failed: {type(e).__name__}: {str(e)[:200]}",
                    )
        if result is None:
            emit_fn(
                run_id,
                "sub-agent-3",
                "ERROR",
                "Synthesis pass returned non-parseable content — no package produced",
            )
            return None
        # Depth retry: expand if the backup synthesis under-produced.
        result = _maybe_expand_for_depth(
            result,
            family,
            llm,
            messages,
            run_id,
            emit_fn,
            budget,
            source=source,
        )
        result = _maybe_correct_execution_defects(
            result,
            llm,
            messages,
            run_id,
            emit_fn,
            ground_truth,
            judged_code,
            package_vulns=package_vulns,
            apt_available=apt_available,
            cve_packages=cve_packages,
            pip_env=pip_env,
        )
        # Same enterprise safety pass whether we came from the loop or the backup.
        report = verify_output(result, budget=budget, run_id=run_id, emit_fn=emit_fn, family=family)
        # Generic placeholder retry — LLM decides discovery cmd vs drop
        result, report = _maybe_expand_for_placeholders(
            result,
            report,
            llm,
            messages,
            run_id,
            emit_fn,
        )
        return (result, report)
    except Exception as e:  # noqa: BLE001
        emit_fn(
            run_id,
            "sub-agent-3",
            "ERROR",
            f"Synthesis pass failed: {type(e).__name__}: {str(e)[:200]}",
        )
        return None
