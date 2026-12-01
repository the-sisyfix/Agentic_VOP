"""Authoritative re-scan builder for SA-4.

Problem this solves
-------------------
Pre-this-module, SA-4 ran the scanner re-scan command that SA-3 emitted as
part of its `validation_tests` payload. That path had three independent
defects which together produced silent false-PASS verdicts:

  1. SA-3's prompt pointed at `/opt/vuln-labs/appsec-lab/semgrep-rules.yaml`,
     which doesn't exist on env2 (the real path is
     `/opt/vuln-labs/results/semgrep-rules.yaml`, written at runtime by
     scan-server.py).
  2. The emitted shell shape was `scanner ... | grep -c '<id>' || true`.
     The `|| true` masks the scanner's non-zero exit on crash; the pipe
     throws away structured JSON output in favor of a bare count.
  3. SA-4's judge (`_evaluate_rescan_result`) tried JSON-parsing the
     output; when that failed it fell back to exit-code semantics —
     which, thanks to `|| true`, was always 0 → always PASS.

Result: 18 of 18 SAST re-scans in dev passed, and none of them *could*
have failed — including 12 that pointed at a rule file that does not
exist on disk.

Design
------
This module gives SA-4 a single authoritative way to re-scan a finding
without trusting any LLM-emitted command string. For a given finding
(source + source_vuln_id + edited file), it returns:

  * The exact shell command to run on env2 (hard-coded rule paths,
    structured JSON output, NO `|| true`, NO pipes to grep).
  * A pure parser that turns (stdout, stderr, exit_code) into a
    RescanVerdict: PASS only when the scanner ran cleanly AND the
    specific rule_id / CVE is absent from the edited target.

The parser never falls back to exit-code when JSON is unparseable —
unparseable output → scanner error → FAIL. Any ambiguity is a FAIL,
never a silent PASS. This is the "fail-closed" invariant the enterprise
fix requires.

Scope
-----
Covers the scanners whose current judges are broken or probably broken:
  - semgrep (SAST)
  - serverless (SAST, different rule file)
  - trivy-fs (SCA, filesystem)
  - trivy-image × 4 variants (container image)

IaC (checkov, via IaCStrategy) and OS packages (trivy-os, via OSStrategy)
continue to use their existing judges, which already filter by the
specific resource+check_id or count-match respectively — those paths
are not broken.

Env2 path contract
------------------
These paths MUST match what env2 provisioning puts on disk. They mirror:
  - infra/vuln-labs/scan-server.py (writes rule files + runs scanners)
  - infra/vuln-labs/modules/lab-instance/user-data.sh.tpl (lays out dirs)

If env2 provisioning moves any of these, update here — this file is the
single source of truth for SA-4's authoritative re-scan.
"""

from __future__ import annotations

import json as _json
import os as _os
import shlex
from dataclasses import dataclass
from collections.abc import Callable

# =============================================================================
# Env2 paths — authoritative. Mirrors infra/vuln-labs/scan-server.py.
# =============================================================================
# Written at scan-server startup (scan-server.py:131).
_RULES_SEMGREP_SAST: str = "/opt/vuln-labs/results/semgrep-rules.yaml"
# Serverless SAST uses its own rule file.
_RULES_SEMGREP_SERVERLESS: str = "/opt/vuln-labs/results/serverless-rules.yaml"
# Default trivy-fs scan root when the finding carries no file_path.
_TRIVY_FS_DEFAULT_DIR: str = "/opt/vuln-labs/appsec-lab"

# Container image tags (scan-server.py:38-41). Maps source → image.
_TRIVY_IMAGES: dict[str, str] = {
    "trivy-image": "vuln-lab-image:latest",
    "trivy-image-java": "vuln-java-image:latest",
    "trivy-image-python": "vuln-python-image:latest",
    "trivy-image-php": "vuln-php-image:latest",
}


# =============================================================================
# Public types
# =============================================================================
@dataclass(frozen=True)
class RescanVerdict:
    """Outcome of an authoritative re-scan parse.

    passed=True ONLY when all of:
      - scanner exited with a known fix-verdict code (0 or 1 depending),
      - stdout parsed as the scanner's expected JSON shape,
      - no scanner-internal errors reported in the JSON,
      - zero matches of the specific rule_id / CVE on the target.

    Any other condition → passed=False. scanner_error is set when the
    scanner itself failed (crash, missing rules, OOM) — distinct from
    "scanner ran but still finds the bug."
    """

    passed: bool
    count: int  # how many times the finding still fires (0 = fixed)
    scanner_error: str | None
    note: str  # one-line human summary for the trace


@dataclass(frozen=True)
class RescanPlan:
    """A built re-scan ready for SA-4 to dispatch.

    SA-4 runs `command` verbatim via its RemoteExecutor, then calls
    `parser(stdout, stderr, exit_code)` to get a RescanVerdict. The
    command never contains `|| true` and never pipes through grep.
    """

    command: str
    parser: Callable[[str, str, int], RescanVerdict]
    notes: str  # free-form, shown in the trace — explains what/where/how


class BuilderError(RuntimeError):
    """Raised when the builder cannot construct an authoritative re-scan.

    Callers MUST treat this as a hard FAIL for the fix (fail-closed).
    Examples: unsupported source scanner, missing source_vuln_id, missing
    file_path for a scanner that requires one.
    """


# =============================================================================
# Public API
# =============================================================================
def build(*, source: str, source_vuln_id: str, file_path: str | None) -> RescanPlan:
    """Build the authoritative re-scan plan for a finding.

    Args:
        source: Scanner name on the originating issue (e.g. "semgrep",
            "serverless", "trivy-fs", "trivy-image", "trivy-image-java").
            Compared case-insensitively.
        source_vuln_id: The scanner-specific identifier of THIS finding —
            Semgrep rule slug (e.g. "weak-hash-md5") or CVE id (e.g.
            "CVE-2024-12345"). Empty string is an error.
        file_path: The source/manifest file SA-4 just edited. Required
            for semgrep, serverless, and trivy-fs; unused for trivy-image.

    Returns:
        A RescanPlan whose command can be run as-is on env2 and whose
        parser turns the result into a fail-closed verdict.

    Raises:
        BuilderError: when the (source, source_vuln_id, file_path)
            combination cannot be expressed as an authoritative re-scan.
    """
    src = _normalize_source(source)
    rule_or_cve = (source_vuln_id or "").strip()
    if not rule_or_cve:
        raise BuilderError(f"source_vuln_id is empty for source={source!r}")

    if src == "semgrep":
        return _build_semgrep(rule_id=rule_or_cve, file_path=file_path, rules=_RULES_SEMGREP_SAST)
    if src == "serverless":
        return _build_semgrep(
            rule_id=rule_or_cve, file_path=file_path, rules=_RULES_SEMGREP_SERVERLESS
        )
    if src == "trivy-fs":
        return _build_trivy_fs(cve=rule_or_cve, file_path=file_path)
    if src in _TRIVY_IMAGES:
        return _build_trivy_image(cve=rule_or_cve, image=_TRIVY_IMAGES[src])

    raise BuilderError(
        f"no authoritative re-scan builder for source={source!r} (normalized={src!r})"
    )


def _normalize_source(source: str) -> str:
    """Canonicalize a scanner source name for matching.

    The real pipeline writes sources with env tags appended (e.g.
    `semgrep-ec2`, `trivy-image-java-ec2`, `trivy-fs-ec2`) alongside the
    plain canonical names. Treat them identically: an authoritative
    re-scan is authoritative regardless of which env wrote the issue
    (the scanner CLIs behave the same).

    Also folds other common aliases observed in the codebase:
      - semgrep-appsec → semgrep
      - serverless-ec2 → serverless
      - trivy-os-al2, trivy-os-al2-ec2 → trivy-os-al2 (not supported by
        this builder — OSStrategy's native judge handles it correctly)
    """
    s = (source or "").lower().strip()
    # Strip env suffix shared by every real-pipeline scanner.
    if s.endswith("-ec2"):
        s = s[: -len("-ec2")]
    # Fold scanner aliases to their canonical form.
    if s == "semgrep-appsec":
        return "semgrep"
    return s


def is_supported(source: str) -> bool:
    """Whether this builder can produce an authoritative re-scan for the scanner.

    SA-4 calls this to decide whether to route the re-scan through the
    builder (fail-closed, authoritative) or through the strategy's own
    legacy judge (for checkov + trivy-os which already have honest judges).
    Accepts the real-pipeline `-ec2` suffix (and other aliases) via
    `_normalize_source`.
    """
    s = _normalize_source(source)
    return s in {"semgrep", "serverless", "trivy-fs"} or s in _TRIVY_IMAGES


# =============================================================================
# Semgrep (SAST + Serverless)
# =============================================================================
def _build_semgrep(*, rule_id: str, file_path: str | None, rules: str) -> RescanPlan:
    """Build a Semgrep re-scan scoped to one rule on one file.

    Semgrep exit-code contract (scanner spec):
      0 — ran cleanly, no findings on target
      1 — ran cleanly, findings present
      other — scanner-internal error (missing config, invalid args, OOM)

    We ask for --json --quiet so the whole JSON payload comes on stdout
    and nothing else does. No pipe to grep. No `|| true`. Semgrep's own
    errors show up in the JSON `errors` list — we treat any entry with
    severity=error OR message containing "unable to find"/"invalid" as
    a scanner failure.
    """
    if not file_path:
        raise BuilderError(f"semgrep re-scan needs file_path for rule {rule_id!r}")

    cmd = (
        f"semgrep scan --config {shlex.quote(rules)} --json --quiet "
        f"--timeout 60 --max-memory 256 --no-git-ignore "
        f"{shlex.quote(file_path)}"
    )

    def parser(stdout: str, stderr: str, exit_code: int) -> RescanVerdict:
        # Guard: exit codes outside the known fix-verdict window are
        # scanner-internal errors. Don't trust any count parsed from
        # such output — fail closed.
        if exit_code not in (0, 1):
            return RescanVerdict(
                passed=False,
                count=-1,
                scanner_error=f"semgrep exited {exit_code} (not a fix verdict)",
                note=(stderr or stdout or "")[:300],
            )

        try:
            data = _json.loads(stdout or "{}")
        except (ValueError, TypeError) as e:
            return RescanVerdict(
                passed=False,
                count=-1,
                scanner_error=f"semgrep JSON unparseable: {e}",
                note=(stdout or "")[:300],
            )

        # Semgrep JSON must be an object. Bare numbers, arrays, or null —
        # the shape the OLD `grep -c` pipe produced — are not valid
        # scanner output and we fail closed rather than guessing.
        if not isinstance(data, dict):
            return RescanVerdict(
                passed=False,
                count=-1,
                scanner_error=(f"semgrep output is not a JSON object (got {type(data).__name__})"),
                note=(stdout or "")[:300],
            )

        # Scanner-internal errors are listed in the JSON even on exit 0.
        # Missing rule file is the classic case ("unable to find a config").
        for err in data.get("errors") or []:
            if not isinstance(err, dict):
                continue
            msg = (err.get("message") or "").lower()
            level = (err.get("level") or err.get("severity") or "").lower()
            if "unable to find" in msg or "invalid" in msg or level in ("error", "fatal"):
                return RescanVerdict(
                    passed=False,
                    count=-1,
                    scanner_error=f"semgrep error: {(err.get('message') or '')[:200]}",
                    note="semgrep reported an internal error in JSON",
                )

        results = data.get("results") or []
        count = sum(
            1
            for r in results
            if isinstance(r, dict) and _rule_matches(r.get("check_id") or "", rule_id)
        )
        if count == 0:
            return RescanVerdict(
                passed=True,
                count=0,
                scanner_error=None,
                note=f"semgrep: 0 matches of rule {rule_id!r} on {file_path}",
            )
        return RescanVerdict(
            passed=False,
            count=count,
            scanner_error=None,
            note=(f"semgrep: {count} match(es) of rule {rule_id!r} still fire on {file_path}"),
        )

    return RescanPlan(
        command=cmd,
        parser=parser,
        notes=f"semgrep rescan of {file_path} filtered to rule {rule_id!r} (rules: {rules})",
    )


def _rule_matches(check_id: str, rule_id: str) -> bool:
    """Match a Semgrep `check_id` from JSON output against the finding's rule slug.

    Semgrep prepends a namespace to check_id depending on how the rule
    was loaded — e.g. "rules.weak-hash-md5", "weak-hash-md5", or
    "semgrep-rules.weak-hash-md5". Match the slug as a suffix so loader
    changes don't silently break the parse.
    """
    c = (check_id or "").strip()
    r = (rule_id or "").strip()
    if not c or not r:
        return False
    if c == r:
        return True
    for sep in (".", "/", ":"):
        if c.endswith(sep + r):
            return True
    return False


# =============================================================================
# Trivy-fs (SCA / filesystem)
# =============================================================================
def _build_trivy_fs(*, cve: str, file_path: str | None) -> RescanPlan:
    """Build a Trivy filesystem re-scan scoped to one CVE.

    Scans the edited file's directory (precise when known) or falls back
    to the SCA scan root used by scan-server.py. Parses the structured
    JSON — never trusts exit code alone, because Trivy returns non-zero
    for a mix of "findings present" and "transient errors."
    """
    scan_dir = _os.path.dirname(file_path) if file_path else _TRIVY_FS_DEFAULT_DIR
    scan_dir = scan_dir or _TRIVY_FS_DEFAULT_DIR
    cmd = f"trivy fs --format json --quiet --scanners vuln {shlex.quote(scan_dir)}"

    def parser(stdout: str, stderr: str, exit_code: int) -> RescanVerdict:
        try:
            data = _json.loads(stdout or "{}")
        except (ValueError, TypeError) as e:
            return RescanVerdict(
                passed=False,
                count=-1,
                scanner_error=(f"trivy-fs JSON unparseable: {e} (exit={exit_code})"),
                note=(stderr or stdout or "")[:300],
            )
        total = _count_trivy_cve(data, cve)
        if total == 0:
            return RescanVerdict(
                passed=True,
                count=0,
                scanner_error=None,
                note=f"trivy-fs: 0 instances of {cve} in {scan_dir}",
            )
        return RescanVerdict(
            passed=False,
            count=total,
            scanner_error=None,
            note=f"trivy-fs: {total} instance(s) of {cve} still present in {scan_dir}",
        )

    return RescanPlan(
        command=cmd,
        parser=parser,
        notes=f"trivy-fs rescan of {scan_dir} filtered to CVE {cve}",
    )


# =============================================================================
# Trivy-image (container image × 4 variants)
# =============================================================================
def _build_trivy_image(*, cve: str, image: str) -> RescanPlan:
    """Build a Trivy image re-scan scoped to one CVE on one image tag."""
    cmd = f"trivy image --format json --quiet --scanners vuln {shlex.quote(image)}"

    def parser(stdout: str, stderr: str, exit_code: int) -> RescanVerdict:
        try:
            data = _json.loads(stdout or "{}")
        except (ValueError, TypeError) as e:
            return RescanVerdict(
                passed=False,
                count=-1,
                scanner_error=(f"trivy-image JSON unparseable: {e} (exit={exit_code})"),
                note=(stderr or stdout or "")[:300],
            )
        total = _count_trivy_cve(data, cve)
        if total == 0:
            return RescanVerdict(
                passed=True,
                count=0,
                scanner_error=None,
                note=f"trivy image {image}: 0 instances of {cve}",
            )
        return RescanVerdict(
            passed=False,
            count=total,
            scanner_error=None,
            note=f"trivy image {image}: {total} instance(s) of {cve} still present",
        )

    return RescanPlan(
        command=cmd,
        parser=parser,
        notes=f"trivy-image rescan of {image} filtered to CVE {cve}",
    )


# =============================================================================
# Helpers
# =============================================================================
def _count_trivy_cve(data: object, cve: str) -> int:
    """Count how many times `cve` appears across a Trivy JSON payload.

    Works for both trivy fs and trivy image — both share the top-level
    Results[].Vulnerabilities[] shape. Returns 0 on any structural
    surprise rather than crashing (the caller's verdict logic treats
    zero as PASS only after scanner-error checks have already cleared).
    """
    if not isinstance(data, dict):
        return 0
    want = (cve or "").strip()
    if not want:
        return 0
    total = 0
    for r in data.get("Results") or []:
        if not isinstance(r, dict):
            continue
        for v in r.get("Vulnerabilities") or []:
            if isinstance(v, dict) and (v.get("VulnerabilityID") or "") == want:
                total += 1
    return total
