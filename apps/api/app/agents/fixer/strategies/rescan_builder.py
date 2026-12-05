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
import re as _re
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


# Version of the judging logic in this module. Stamped on every validation
# result it produces and on every KB recipe captured from such a run, so a
# recipe "proven" by an older, weaker judge is never replayed as proven.
# Bump this whenever a change could flip a past verdict.
JUDGE_VERSION: int = 3
JUDGE_TAG: str = f"rescan_builder/v{JUDGE_VERSION}"

# The target must not be able to hide a finding from its own judge. Scanners
# honour in-repo suppressions by default: a `# nosemgrep` comment on the line,
# or a `.trivyignore` / `trivy.yaml` (ignore list, severity filter) in the
# scanned directory. Any of these, written by a plan, would make the re-scan
# report the finding gone without the code changing. The judge ignores them
# all; the edit itself is still what has to remove the finding.
_SEMGREP_NO_SUPPRESSION = "--disable-nosem"
_TRIVY_NO_SUPPRESSION = "--ignorefile '' --config /dev/null"

# Semgrep rule slugs are plain identifiers. Anything else is refused rather
# than interpolated into a shell command.
_RULE_SLUG_RE = _re.compile(r"^[A-Za-z0-9_-]+$")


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


def kb_judge_requirement(source: str) -> int | None:
    """Minimum KB `judge_version` a recipe needs to be reused for this scanner.

    For scanners this builder judges, a recipe is only trustworthy if the run
    that proved it was judged by the current fail-closed logic. Returns None
    for scanners this module does not judge (no requirement imposed).
    """
    return JUDGE_VERSION if is_supported(source) else None


def build_rule_presence_check(*, source: str, source_vuln_id: str) -> RescanPlan | None:
    """Check that a Semgrep rule is actually loaded from the rule file SA-4 scans with.

    "Scanner reports 0 matches" only means the finding is gone if the scanner
    was looking for it. A finding whose rule id is missing from the rule file
    (renamed rule, wrong file) would otherwise read as "already fixed".
    Returns None for scanners where this check does not apply (trivy: the
    vulnerability DB, not a local rule file, decides what is detectable).
    """
    src = _normalize_source(source)
    if src == "semgrep":
        rules = _RULES_SEMGREP_SAST
    elif src == "serverless":
        rules = _RULES_SEMGREP_SERVERLESS
    else:
        return None
    slug = rule_slug(source_vuln_id)
    if not _RULE_SLUG_RE.match(slug):
        raise BuilderError(f"rule id {source_vuln_id!r} is not a plain identifier")
    quote = "[\"']?"
    pattern = f"^[[:space:]]*-?[[:space:]]*id:[[:space:]]*{quote}{slug}{quote}[[:space:]]*$"
    cmd = f"grep -cE {shlex.quote(pattern)} {shlex.quote(rules)}"

    def parser(stdout: str, stderr: str, exit_code: int) -> RescanVerdict:
        # grep: 0 = matched, 1 = no match, 2+ = error (e.g. file missing).
        text = (stdout or "").strip()
        if exit_code not in (0, 1) or not text.isdigit():
            return _fail(
                f"rule file check failed (exit={exit_code}): {(stderr or text)[:200]}",
                f"could not read {rules}",
            )
        n = int(text)
        if n >= 1:
            return RescanVerdict(
                passed=True, count=n, scanner_error=None, note=f"rule {slug!r} loaded from {rules}"
            )
        return _fail(
            f"rule {slug!r} is not defined in {rules}",
            "the scanner is not looking for this finding, so its absence proves nothing",
        )

    return RescanPlan(command=cmd, parser=parser, notes=f"rule {slug!r} present in {rules}")


# =============================================================================
# Finding identity for Semgrep (semgrep + serverless only)
# =============================================================================
# A Semgrep rule can match several lines in one file, and each match is its own
# finding. Judging "does the rule fire anywhere" rolls back a correct fix for
# one finding because a sibling finding is still open. A finding is therefore
# identified by a fingerprint of the code it matched: SHA-256 of the matched
# lines with all whitespace collapsed. This survives line shifts from earlier
# edits, and never stores or logs the code itself (findings like hardcoded
# secrets contain the secret).
#
# MUST stay identical to infra/vuln-labs/scan-server.py `_code_fingerprint`,
# which stamps the same fingerprint on findings at scan time.
_FINGERPRINT_SCANNERS = frozenset({"semgrep", "serverless"})

# Runs on the target. Reads the file and prints {"a:b": sha256} for each line
# range — hashes only, so no source text reaches the trace.
_FINGERPRINT_SCRIPT = (
    "import hashlib,json,sys\n"
    "L=open(sys.argv[1],encoding='utf-8',errors='replace').read().splitlines()\n"
    "o={}\n"
    "for r in sys.argv[2:]:\n"
    "    a,b=(int(x) for x in r.split(':'))\n"
    "    t=' '.join(' '.join(L[a-1:b]).split())\n"
    "    o[r]=hashlib.sha256(t.encode()).hexdigest() if 0<a<=b<=len(L) else None\n"
    "print(json.dumps(o))\n"
)


def supports_fingerprints(source: str) -> bool:
    """Whether findings from this scanner are judged per finding (by code fingerprint)."""
    return _normalize_source(source) in _FINGERPRINT_SCANNERS


def code_fingerprint(lines: list[str]) -> str:
    """Fingerprint of matched source lines (whitespace-insensitive)."""
    import hashlib  # noqa: PLC0415

    text = " ".join(" ".join(lines).split())
    return hashlib.sha256(text.encode()).hexdigest()


def semgrep_rule_ranges(stdout: str, rule_id: str) -> list[tuple[int, int]] | None:
    """(start_line, end_line) of every match of `rule_id` in semgrep JSON. None if unreadable."""
    data, err = _load_json_object(stdout, "semgrep")
    if err or not isinstance(data.get("results"), list):
        return None
    ranges: list[tuple[int, int]] = []
    for r in data["results"]:
        if not isinstance(r, dict) or not _rule_matches(r.get("check_id") or "", rule_id):
            continue
        start = (r.get("start") or {}).get("line")
        end = (r.get("end") or {}).get("line")
        if not isinstance(start, int) or not isinstance(end, int) or start < 1 or end < start:
            return None  # a match we cannot locate makes the whole set untrustworthy
        ranges.append((start, end))
    return ranges


def build_fingerprint_read(
    file_path: str, ranges: list[tuple[int, int]]
) -> tuple[str, Callable[[str, str, int], dict[tuple[int, int], str] | None]]:
    """Command + parser that fingerprint the given line ranges of `file_path` on the target."""
    args = " ".join(f"{a}:{b}" for a, b in ranges)
    cmd = f"python3 -c {shlex.quote(_FINGERPRINT_SCRIPT)} {shlex.quote(file_path)} {args}".rstrip()

    def parser(stdout: str, stderr: str, exit_code: int) -> dict[tuple[int, int], str] | None:
        if exit_code != 0:
            return None
        data, err = _load_json_object(stdout, "fingerprint")
        if err:
            return None
        out: dict[tuple[int, int], str] = {}
        for a, b in ranges:
            fp = data.get(f"{a}:{b}")
            if not isinstance(fp, str) or len(fp) != 64:
                return None  # any unreadable range → no per-finding verdict
            out[(a, b)] = fp
        return out

    return cmd, parser


def rule_slug(rule_id: str) -> str:
    """The bare rule slug from a possibly namespaced Semgrep id."""
    r = (rule_id or "").strip()
    for sep in ("/", ":"):
        r = r.rsplit(sep, 1)[-1]
    return r.rsplit(".", 1)[-1]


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


# A container image reference: name[:tag][@sha256:digest], lowercase name.
_IMAGE_REF_RE = _re.compile(
    r"^[a-z0-9][a-z0-9._/-]*(?::[A-Za-z0-9._-]{1,128})?(?:@sha256:[0-9a-f]{64})?$"
)


def image_ref_from_target(target: str | None) -> str | None:
    """The image named by a scan target like 'vuln-java-image:latest (debian 10.2)'.

    None when the target is not an image reference: Trivy reports language
    packages under targets such as 'Python' or 'Java'.
    """
    hint = (target or "").split("(")[0].strip()
    if (":" in hint or "/" in hint) and _IMAGE_REF_RE.match(hint):
        return hint
    return None


def image_ref_for(source: str, target: str | None = None) -> str | None:
    """The single image a container-image finding is fixed on and judged on.

    The scanner's configured image wins: it is the image the re-scan judges,
    so backup, rebuild and rollback must use the same one. Otherwise the image
    named by the finding's scan target. None when neither is known; callers
    must refuse rather than fall back to some other lab's image.
    """
    return _TRIVY_IMAGES.get(_normalize_source(source)) or image_ref_from_target(target)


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
        f"--timeout 60 --max-memory 256 --no-git-ignore {_SEMGREP_NO_SUPPRESSION} "
        f"{shlex.quote(file_path)}"
    )

    def parser(stdout: str, stderr: str, exit_code: int) -> RescanVerdict:
        # Exit codes outside the known fix-verdict window are scanner-internal
        # errors. Don't trust any count parsed from such output.
        if exit_code not in (0, 1):
            return _fail(
                f"semgrep exited {exit_code} (not a fix verdict)",
                (stderr or stdout or "")[:300],
            )

        data, err = _load_json_object(stdout, "semgrep")
        if err:
            return _fail(err, (stderr or stdout or "")[:300])

        # A real semgrep --json payload always carries a `results` list, even
        # when empty. Its absence means this is not semgrep output (crash
        # banner, wrong binary, truncated write) — never read it as "clean".
        results = data.get("results")
        if not isinstance(results, list):
            return _fail("semgrep JSON has no `results` list", (stdout or "")[:300])

        # Scanner-internal errors are listed in the JSON even on exit 0.
        # Missing rule file is the classic case ("unable to find a config").
        # A parse/skip error on the TARGET file is also fatal: semgrep drops
        # a file it cannot parse, which would otherwise read as "0 findings".
        for e in data.get("errors") or []:
            if not isinstance(e, dict):
                continue
            msg = (e.get("message") or "").lower()
            level = (e.get("level") or e.get("severity") or "").lower()
            if "unable to find" in msg or "invalid" in msg or level in ("error", "fatal"):
                return _fail(
                    f"semgrep error: {(e.get('message') or '')[:200]}",
                    "semgrep reported an internal error in JSON",
                )
            if _same_path(e.get("path"), file_path):
                return _fail(
                    f"semgrep could not analyse target {file_path}: {(e.get('message') or '')[:200]}",
                    "target file produced a scanner error (e.g. syntax error after edit)",
                )
        skipped = ((data.get("paths") or {}).get("skipped")) or []
        for sk in skipped:
            if _same_path(sk.get("path") if isinstance(sk, dict) else sk, file_path):
                return _fail(
                    f"semgrep skipped target {file_path}",
                    "target file was skipped by the scanner, so 0 findings proves nothing",
                )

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
            note=f"semgrep: {count} match(es) of rule {rule_id!r} still fire on {file_path}",
        )

    return RescanPlan(
        command=cmd,
        parser=parser,
        notes=f"semgrep rescan of {file_path} filtered to rule {rule_id!r} (rules: {rules})",
    )


def _rule_matches(check_id: str, rule_id: str) -> bool:
    """Match a Semgrep `check_id` from JSON output against the finding's rule id.

    Semgrep prefixes check_id with a namespace derived from the rule file's
    path (e.g. "opt.vuln-labs.results.semgrep-rules.weak-hash-md5"), while
    the finding's `source_vuln_id` may be the bare slug, or the full
    namespaced id, depending on how SA-1 normalised it. Accept either one
    being a dotted/slashed suffix of the other, so a naming difference can
    never turn a still-firing rule into a silent PASS.
    """
    c = (check_id or "").strip()
    r = (rule_id or "").strip()
    if not c or not r:
        return False
    if c == r:
        return True
    return any(c.endswith(sep + r) or r.endswith(sep + c) for sep in (".", "/", ":"))


def rule_ids_match(a: str, b: str) -> bool:
    """Whether two rule ids / CVEs name the same finding (namespace-tolerant)."""
    return _rule_matches(a, b)


def _same_path(a: object, b: str | None) -> bool:
    """True when two file paths refer to the same file (exact, or one is a suffix)."""
    if not isinstance(a, str) or not a or not b:
        return False
    x, y = _os.path.normpath(a), _os.path.normpath(b)
    return (
        x == y or x.endswith(_os.sep + y.lstrip(_os.sep)) or y.endswith(_os.sep + x.lstrip(_os.sep))
    )


# =============================================================================
# Trivy-fs (SCA / filesystem)
# =============================================================================
# Remote output reaches SA-4 through SSM, which returns at most 24,000
# characters. A full `trivy fs --format json` report (every vulnerability with
# its description) blows past that and arrives truncated, so trivy-fs asks for
# exactly what the judge needs instead: one line per vulnerability, framed by
# begin/end markers. The end marker proves the output is complete.
_TRIVY_FS_BEGIN = "VOP_TRIVY_FS_BEGIN"
_TRIVY_FS_END = "VOP_TRIVY_FS_END"
_TRIVY_FS_TEMPLATE = (
    '{{- "' + _TRIVY_FS_BEGIN + '" }}'
    "{{- range . }}{{- $t := .Target }}"
    "{{- range .Vulnerabilities }}\n{{ .VulnerabilityID }}\t{{ .PkgName }}\t{{ $t }}{{- end }}"
    "{{- end }}\n" + _TRIVY_FS_END + "\n"
)


def _build_trivy_fs(*, cve: str, file_path: str | None) -> RescanPlan:
    """Build a Trivy filesystem re-scan scoped to one CVE.

    Scans the edited manifest's directory (or the SCA scan root). Output is
    trivy's own template rendering — no pipes, no post-processing — reduced
    to vulnerability id, package and target per line so it fits the remote
    output limit. Fail-closed: non-zero exit, missing begin/end marker
    (crash or truncation) or a malformed line is a scanner error.
    """
    scan_dir = _os.path.dirname(file_path) if file_path else _TRIVY_FS_DEFAULT_DIR
    scan_dir = scan_dir or _TRIVY_FS_DEFAULT_DIR
    cmd = (
        f"trivy fs --quiet --scanners vuln {_TRIVY_NO_SUPPRESSION} --format template "
        f"--template {shlex.quote(_TRIVY_FS_TEMPLATE)} {shlex.quote(scan_dir)}"
    )

    def parser(stdout: str, stderr: str, exit_code: int) -> RescanVerdict:
        if exit_code != 0:
            return _fail(
                f"trivy-fs exited {exit_code} (scanner failure, not a fix verdict)",
                (stderr or stdout or "")[:300],
            )
        lines = [ln for ln in (stdout or "").splitlines() if ln.strip()]
        if not lines or lines[0].strip() != _TRIVY_FS_BEGIN:
            return _fail(
                "trivy-fs report has no begin marker (not a complete report)", (stdout or "")[:300]
            )
        if lines[-1].strip() != _TRIVY_FS_END:
            return _fail(
                "trivy-fs report has no end marker (output truncated or interrupted)",
                (stdout or "")[-300:],
            )
        total = 0
        for ln in lines[1:-1]:
            parts = ln.split("\t")
            if len(parts) != 3 or not parts[0].strip():
                return _fail(f"trivy-fs report line is malformed: {ln[:120]!r}", "")
            if parts[0].strip() == cve:
                total += 1
        if total == 0:
            return RescanVerdict(
                passed=True,
                count=0,
                scanner_error=None,
                note=f"trivy-fs: 0 instances of {cve} in {scan_dir} ({len(lines) - 2} other vulnerability line(s))",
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


@dataclass(frozen=True)
class PackageVuln:
    """One open vulnerability of a package, as trivy reports it now."""

    vuln_id: str
    installed_version: str
    fixed_version: str
    target: str


_PKG_NAME_RE = _re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
_PKG_BEGIN = "VOP_PKG_VULNS_BEGIN"
_PKG_END = "VOP_PKG_VULNS_END"


def build_package_vulns_read(
    *, file_path: str | None, package: str
) -> tuple[str, Callable[[str, str, int], list[PackageVuln] | None]]:
    """Every open vulnerability of `package` in the manifest's directory (planning input).

    Read-only and separate from the judge: SA-3 uses it to choose one version
    that fixes all of a package's findings instead of racing them. Same
    suppression-proof flags as the judge. The parser returns None on any doubt
    (scanner error, truncated or malformed output).
    """
    if not _PKG_NAME_RE.match(package or ""):
        raise BuilderError(f"package name {package!r} is not a plain identifier; refusing to build")
    scan_dir = (_os.path.dirname(file_path) if file_path else "") or _TRIVY_FS_DEFAULT_DIR
    template = (
        '{{- "' + _PKG_BEGIN + '" }}'
        "{{- range . }}{{- $t := .Target }}{{- range .Vulnerabilities }}"
        '{{- if eq .PkgName "' + package + '" }}'
        "\n{{ .VulnerabilityID }}\t{{ .InstalledVersion }}\t{{ .FixedVersion }}\t{{ $t }}"
        "{{- end }}{{- end }}{{- end }}\n" + _PKG_END + "\n"
    )
    cmd = (
        f"trivy fs --quiet --scanners vuln {_TRIVY_NO_SUPPRESSION} --format template "
        f"--template {shlex.quote(template)} {shlex.quote(scan_dir)}"
    )

    def parser(stdout: str, stderr: str, exit_code: int) -> list[PackageVuln] | None:
        if exit_code != 0:
            return None
        lines = [ln for ln in (stdout or "").splitlines() if ln.strip()]
        if not lines or lines[0].strip() != _PKG_BEGIN or lines[-1].strip() != _PKG_END:
            return None
        out: list[PackageVuln] = []
        for ln in lines[1:-1]:
            parts = ln.split("\t")
            if len(parts) != 4 or not parts[0].strip():
                return None
            out.append(PackageVuln(*(p.strip() for p in parts)))
        return out

    return cmd, parser


# =============================================================================
# Trivy-image (container image × 4 variants)
# =============================================================================
# A full `trivy image --format json` report embeds every vulnerability's
# description: 945,747 characters for python:3.8-slim-buster alone, far past
# the 24,000-character remote output limit. The image re-scan therefore asks
# trivy to render only what the judge needs: one TARGET line per scanned
# target (with its vulnerability count, proving the target was analysed) and
# one MATCH line per package still carrying the judged CVE. The end marker
# proves the output is complete.
_TRIVY_IMAGE_BEGIN = "VOP_TRIVY_IMAGE_BEGIN"
_TRIVY_IMAGE_END = "VOP_TRIVY_IMAGE_END"
# Vulnerability ids trivy reports (CVE-…, GHSA-…, DLA-…, TEMP-…, GO-…). Anything
# else is refused rather than interpolated into a template and a shell command.
_VULN_ID_RE = _re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:+-]{1,127}$")


def build_image_package_vulns_read(
    *, image: str, package: str
) -> tuple[str, Callable[[str, str, int], list[PackageVuln] | None]]:
    """Every open vulnerability of `package` in a local image (read-only, not the judge).

    Same flags as the image judge. Used to tell "this id is gone" from "the
    scanner names it differently" and to list a package's open findings for
    planning. The parser returns None on any doubt.
    """
    if not _PKG_NAME_RE.match(package or ""):
        raise BuilderError(f"package name {package!r} is not a plain identifier; refusing to build")
    if not _IMAGE_REF_RE.match(image or ""):
        raise BuilderError(f"image ref {image!r} is not a plain image reference; refusing to build")
    template = (
        '{{- "' + _PKG_BEGIN + '" }}'
        "{{- range . }}{{- $t := .Target }}{{- range .Vulnerabilities }}"
        '{{- if eq .PkgName "' + package + '" }}'
        "\n{{ .VulnerabilityID }}\t{{ .InstalledVersion }}\t{{ .FixedVersion }}\t{{ $t }}"
        "{{- end }}{{- end }}{{- end }}\n" + _PKG_END + "\n"
    )
    cmd = (
        f"trivy image --quiet --scanners vuln --image-src docker {_TRIVY_NO_SUPPRESSION} "
        f"--format template --template {shlex.quote(template)} {shlex.quote(image)}"
    )

    def parser(stdout: str, stderr: str, exit_code: int) -> list[PackageVuln] | None:
        if exit_code != 0:
            return None
        lines = [ln for ln in (stdout or "").splitlines() if ln.strip()]
        if not lines or lines[0].strip() != _PKG_BEGIN or lines[-1].strip() != _PKG_END:
            return None
        out: list[PackageVuln] = []
        for ln in lines[1:-1]:
            parts = ln.split("\t")
            if len(parts) != 4 or not parts[0].strip():
                return None
            out.append(PackageVuln(*(p.strip() for p in parts)))
        return out

    return cmd, parser


def _trivy_image_template(cve: str) -> str:
    return (
        '{{- "' + _TRIVY_IMAGE_BEGIN + '" }}'
        "{{- range . }}{{- $t := .Target }}"
        "\nTARGET\t{{ len .Vulnerabilities }}\t{{ $t }}"
        "{{- range .Vulnerabilities }}"
        '{{- if eq .VulnerabilityID "' + cve + '" }}'
        "\nMATCH\t{{ .PkgName }}\t{{ .InstalledVersion }}\t{{ .FixedVersion }}\t{{ $t }}"
        "{{- end }}{{- end }}{{- end }}\n" + _TRIVY_IMAGE_END + "\n"
    )


@dataclass(frozen=True)
class ImageMatch:
    """One package in the image that still carries the judged CVE."""

    package: str
    installed_version: str
    fixed_version: str
    target: str


def parse_trivy_image_report(
    stdout: str, stderr: str, exit_code: int
) -> tuple[int, int, list[ImageMatch]] | str:
    """Parse the CVE-filtered trivy-image report: (targets, vuln records, matches).

    Returns an error string, never a partial result, when the scan failed or
    the report is incomplete or malformed.
    """
    if exit_code != 0:
        return f"trivy-image exited {exit_code} (scanner failure, not a fix verdict)"
    lines = [ln for ln in (stdout or "").splitlines() if ln.strip()]
    if not lines or lines[0].strip() != _TRIVY_IMAGE_BEGIN:
        return "trivy-image report has no begin marker (not a complete report)"
    if lines[-1].strip() != _TRIVY_IMAGE_END:
        return "trivy-image report has no end marker (output truncated or interrupted)"
    targets = 0
    scanned_vulns = 0
    matches: list[ImageMatch] = []
    for ln in lines[1:-1]:
        parts = ln.split("\t")
        if parts[0] == "TARGET" and len(parts) == 3 and parts[1].strip().isdigit():
            targets += 1
            scanned_vulns += int(parts[1])
        elif parts[0] == "MATCH" and len(parts) == 5 and parts[1].strip():
            matches.append(ImageMatch(*(p.strip() for p in parts[1:])))
        else:
            return f"trivy-image report line is malformed: {ln[:120]!r}"
    return targets, scanned_vulns, matches


def _build_trivy_image(*, cve: str, image: str) -> RescanPlan:
    """Build a Trivy image re-scan scoped to one CVE on one image tag.

    `--image-src docker` judges the image in the target's local Docker daemon
    (the one SA-4 rebuilt), never a registry copy: a missing local image is a
    scanner error, not a pass. The CVE is judged across the whole image: it
    passes only when no package in any target still carries it.

    Fail-closed: non-zero exit, missing begin/end marker (crash or
    truncation), a malformed line, or a report with no scanned target is a
    scanner error.
    """
    if not _VULN_ID_RE.match(cve):
        raise BuilderError(f"vulnerability id {cve!r} is not a plain trivy id; refusing to build")
    cmd = (
        f"trivy image --quiet --scanners vuln --image-src docker {_TRIVY_NO_SUPPRESSION} "
        f"--format template "
        f"--template {shlex.quote(_trivy_image_template(cve))} {shlex.quote(image)}"
    )

    def parser(stdout: str, stderr: str, exit_code: int) -> RescanVerdict:
        report = parse_trivy_image_report(stdout, stderr, exit_code)
        if isinstance(report, str):
            return _fail(report, (stderr or stdout or "")[:300])
        targets, scanned_vulns, matches = report
        if targets == 0:
            return _fail(
                f"trivy-image analysed no target in {image} (unsupported OS or empty image); "
                "absence of the CVE proves nothing",
                (stderr or "")[:300],
            )
        if not matches:
            return RescanVerdict(
                passed=True,
                count=0,
                scanner_error=None,
                note=(
                    f"trivy image {image}: 0 packages carry {cve} "
                    f"({targets} target(s), {scanned_vulns} other vulnerability record(s))"
                ),
            )
        packages = [f"{m.package} {m.installed_version}".strip() for m in matches]
        shown = ", ".join(packages[:5]) + (" …" if len(packages) > 5 else "")
        return RescanVerdict(
            passed=False,
            count=len(packages),
            scanner_error=None,
            note=f"trivy image {image}: {cve} still present in {len(packages)} package(s): {shown}",
        )

    return RescanPlan(
        command=cmd,
        parser=parser,
        notes=f"trivy-image rescan of local image {image} filtered to {cve}",
    )


# =============================================================================
# Helpers
# =============================================================================
def _fail(scanner_error: str, note: str) -> RescanVerdict:
    """A fail-closed verdict: the re-scan could not prove the finding is gone."""
    return RescanVerdict(passed=False, count=-1, scanner_error=scanner_error, note=note)


def _load_json_object(stdout: str, label: str) -> tuple[dict, str | None]:
    """Parse scanner stdout as a JSON object. Empty or non-object output is an error.

    Never defaults empty output to `{}`: a crashed scanner prints nothing,
    and "nothing" must not be readable as "no findings".
    """
    text = (stdout or "").strip()
    if not text:
        return {}, f"{label} produced no output"
    try:
        data = _json.loads(text)
    except (ValueError, TypeError) as e:
        return {}, f"{label} JSON unparseable: {e}"
    if not isinstance(data, dict):
        return {}, f"{label} output is not a JSON object (got {type(data).__name__})"
    return data, None
