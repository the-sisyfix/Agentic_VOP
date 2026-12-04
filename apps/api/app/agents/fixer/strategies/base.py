"""BaseFixStrategy — the abstract interface every fix strategy implements.

The 5-method shape (per Nikhil's 2026-07-13 architecture doc) is what
keeps the orchestrator family-blind:

  pre_flight_check(ctx) → PreFlightResult      Verify target ready
  backup(ctx)           → BackupResult         Snapshot for rollback
  execute(ctx)          → list[StepResult]     Apply the remediation
  validate(ctx)         → list[ValidationResult]  Test + re-scan
  rollback(ctx)         → list[RollbackResult] Restore pre-fix state

Adding a new family later = new subclass. Orchestrator doesn't change.
The methods return the persistence shapes from `models.py` directly, so
the orchestrator just needs to stitch them into a StrategyOutcome and
write to fix_runs — no per-family branching.

Strategies MAY raise exceptions to signal terminal failure; the
orchestrator catches, marks fix_run as 'failed', and triggers rollback.
Normal control flow (step failure, validation failure) is expressed by
returning results with status=failed / passed=False.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

from ..models import (
    BackupResult,
    FixContext,
    PreFlightResult,
    RollbackResult,
    StepResult,
    ValidationResult,
)
from ..safety import validate_command
from ..tools.remote_exec import CommandTimeoutError, RemoteExecError
from . import rescan_builder


# A text-search assertion: a single grep-family command (optionally negated),
# with no pipes, chaining, redirection into files, or command substitution.
# Anything else — compilers, validators, tests, writes — is not one.
_TEXT_SEARCH_RE = re.compile(r"^\s*(?:!\s*)?(?:grep|egrep|fgrep|rg)\s")
_SHELL_COMPOSITION_RE = re.compile(r"[|;&`]|\$\(|>")


BATCH_COVERED_PREFIX = "__batch_covered_ids__:"


def batch_covered_ids(pathway: dict | None) -> list[int]:
    """Issue ids a batched package covers, from the planner's considerations marker.

    Empty for a single-finding package (no marker).
    """
    for note in (pathway or {}).get("considerations") or []:
        if isinstance(note, str) and note.startswith(BATCH_COVERED_PREFIX):
            return [
                int(x) for x in note[len(BATCH_COVERED_PREFIX) :].split(",") if x.strip().isdigit()
            ]
    return []


def strip_batch_marker(pathway: dict) -> dict:
    """Drop any covered-ids marker from a pathway's considerations before it is stored.

    The planners make one package per finding, so SA-4 must never see the
    marker that turns on its multi-finding judging. Considerations are
    LLM-written text, so the marker is removed rather than trusted.
    """
    notes = pathway.get("considerations")
    if isinstance(notes, list):
        pathway["considerations"] = [
            n for n in notes if not (isinstance(n, str) and n.startswith(BATCH_COVERED_PREFIX))
        ]
    return pathway


def matches_written_by_edit(before: list[str], after: list[str]) -> list[str]:
    """Matches of the rule after the edit that were not there before it, counted as a multiset.

    A fingerprint present more often after the edit than before means the
    edit wrote that code: new vulnerable code, or a finding rewritten into a
    copy of another match. Line shifts do not matter (fingerprints are of code).
    """
    from collections import Counter  # noqa: PLC0415

    return list((Counter(after) - Counter(before)).elements())


def is_text_assertion(command: str) -> bool:
    """True for a lone grep-family check (e.g. `grep -q 'x' file`), nothing else."""
    cmd = (command or "").strip()
    return bool(_TEXT_SEARCH_RE.match(cmd)) and not _SHELL_COMPOSITION_RE.search(cmd)


@dataclass(frozen=True)
class BaselineVerdict:
    """What the pre-edit re-scan says about the finding.

    present — the scanner sees the finding; editing is warranted, and the
              post-edit re-scan must show it gone.
    absent  — the scanner is looking for it and does not see it; nothing
              to fix (e.g. a sibling package already fixed the same rule).
    error   — the scanner could not give a verdict; no fix can be verified,
              so none is attempted.
    """

    state: Literal["present", "absent", "error"]
    note: str
    result: ValidationResult
    # Code fingerprint of this finding, when it could be pinned. The post-edit
    # re-scan then judges this finding alone; None means judge the whole rule.
    instance: str | None = None
    # {start_line: fingerprint} for every finding of the rule in the file,
    # recorded when the target was proven to be in the scanned state.
    snapshot: dict[int, str] | None = None
    # A package covering several findings, each identified: issue_id ->
    # fingerprint. The post-edit re-scan then judges each finding on its own.
    instances: dict[int, str] | None = None
    # Fingerprints of every match of the rule before the edit (see
    # FixContext.rescan_baseline_fps).
    baseline_fps: tuple[str, ...] | None = None


# =============================================================================
# Shared skip-policy regexes — enforce the "static remediation" contract.
#
# The remediation service handles STATIC fixes (edit source, satisfy scanner).
# It does NOT deploy, mutate cloud resources, or perform runtime verification.
# Those belong to CI/CD and QA pipelines downstream. Every enterprise
# remediation platform (Snyk, Kenna, Seemplicity, Armorcode) enforces this
# separation — mixing them causes deploy failures to cascade as fix failures
# and forces the fix env to hold prod-tier IAM permissions.
#
# When a plan step matches either regex, the strategy SKIPS it. The scanner
# re-scan step (semgrep/checkov/trivy against the local file) is exempted by
# strategies via their own _looks_like_rescan check before consulting these.
# =============================================================================
CLOUD_DEPLOY_RE = re.compile(
    r"\b("
    # AWS CLI — mutations & deploys across compute / secrets / IAM / net
    r"aws\s+lambda\s+(update|create|delete|publish|add|remove)-|"
    r"aws\s+secretsmanager\s+(create|update|put|delete|restore|rotate)-|"
    r"aws\s+ssm\s+(put|delete|update)-parameter|"
    r"aws\s+iam\s+(create|delete|attach|detach|put|update|add|remove)-|"
    r"aws\s+ec2\s+(run|terminate|stop|start|create|delete|modify|attach|detach)-|"
    r"aws\s+ecs\s+(update|create|delete|register|deregister)-|"
    r"aws\s+eks\s+(update|create|delete|associate|disassociate)-|"
    r"aws\s+cloudformation\s+(deploy|update-stack|create-stack|delete-stack|execute-change-set)|"
    r"aws\s+s3api\s+(put|delete|create)-|"
    # IaC deploy
    r"terraform\s+(apply|destroy|import|taint)|"
    r"serverless\s+(deploy|remove)|"
    r"sam\s+(deploy|build|sync)|"
    r"cdk\s+(deploy|destroy|bootstrap)|"
    r"pulumi\s+(up|destroy|refresh)|"
    # Container / K8s deploy
    r"docker\s+(push|build|run|start)|"
    r"kubectl\s+(apply|create|delete|patch|edit|replace|rollout|scale)|"
    r"helm\s+(install|upgrade|uninstall|rollback)|"
    r"kustomize\s+(build|edit)|"
    # GCP & Azure equivalents
    r"gcloud\s+(functions|run|compute|iam|kms)\s+(deploy|create|update|delete)|"
    r"az\s+(functionapp|webapp|deployment|role|keyvault)\s+(create|update|deploy|delete)"
    r")\b",
    re.IGNORECASE,
)

CLOUD_RUNTIME_LOOKUP_RE = re.compile(
    r"\b("
    # Runtime secret / config retrieval — meaningful only after deploy
    r"aws\s+secretsmanager\s+get-secret-value|"
    r"aws\s+ssm\s+get-parameter|"
    # Any Lambda invoke/inspect on a deployed function.
    # `aws lambda get-function` and its `-configuration`/`-code`/`-policy`
    # variants all query deployed state — no signal for a static file fix.
    r"aws\s+lambda\s+(invoke|get-function(-code|-configuration|-policy|-url-config)?)|"
    r"aws\s+lambda\s+list-|"
    # GCP/Azure equivalents
    r"gcloud\s+secrets\s+versions\s+access|"
    r"gcloud\s+functions\s+call|"
    r"az\s+keyvault\s+secret\s+show|"
    r"az\s+functionapp\s+function\s+invoke"
    r")\b",
    re.IGNORECASE,
)


def runtime_lookup_skip_reason(command: str) -> str | None:
    """Return a skip reason if `command` matches a runtime-lookup pattern
    that any strategy's validate() phase should suppress.

    Runtime lookups (aws lambda invoke, aws secretsmanager get-secret-value,
    aws ssm get-parameter, aws lambda get-function-configuration, etc.)
    query the DEPLOYED state of AWS resources. They can never verify a
    static-file remediation:

      * They typically fail with AccessDenied on env2's locked-down role.
      * When they succeed, they measure the deployed runtime, not the
        edited source file — orthogonal to what SAST/IaC scanners judge.

    Applies universally across every strategy's validate() phase (iac,
    image, os, code_edit, dependency). Deploy verbs (terraform apply, aws
    lambda update-*, kubectl apply, etc.) are NOT skipped here because
    IaCStrategy legitimately runs them in execute() — that's a different
    hook (`_should_skip_shell_step` on CodeEditStrategy, applied to
    file-only strategies).

    Returns:
        str reason (LLM's plan wrote a runtime-lookup test — skip it)
        None (command isn't a runtime lookup — run it)
    """
    if CLOUD_RUNTIME_LOOKUP_RE.search(command):
        return (
            "validate phase skips runtime-lookup commands (aws secretsmanager "
            "get-secret-value, aws lambda invoke, aws ssm get-parameter, "
            "aws lambda get-function*, ...) — they query the DEPLOYED runtime, "
            "not the edited source file; scanner re-scan is authoritative"
        )
    return None


# =============================================================================
# Shared rescan-result matcher
# =============================================================================
def match_rescan_expected(expected: str, actual: str, exit_code: int) -> bool:
    """Correct comparator for scanner-rescan test outcomes.

    The scanner rescan pattern that SA-3 typically emits is:

        <scanner> ... | grep -c '<check_id>' || true

    * `grep -c` prints an integer count (0 = CVE gone, N>0 = still present).
    * `|| true` forces exit_code to 0 regardless of the count, so exit_code
      alone cannot be trusted to distinguish "fixed" from "not fixed".

    Historic bug (see os_strategy pre-2026-08-31): if `expected == "0"` was
    treated as "check exit_code == 0", the rescan always passed because `||
    true` masks the real result. Real successes and real failures both got
    credited as fixed.

    Semantics here:
      * Empty expected            → trust exit code (backward-compatible).
      * Numeric expected ("0", "3", ...) → strip actual and compare EXACTLY
        (this is the `grep -c` shape — the only correct read of the count).
      * Legacy exit-shape strings ("exit 0", "exit code 0", "command exits 0")
        → trust exit code (backward-compatible for tests written that way).
      * Any other expected string → substring match, with an exit_code == 0
        guard so a legit-crashed rescan doesn't silently "pass".

    No per-CVE, per-scanner, or per-family logic. Same rule for every strategy.
    """
    e = (expected or "").strip()
    if not e:
        return exit_code == 0
    # `grep -c` numeric count → exact match, tolerating scanner stderr noise.
    # Scanners like trivy emit INFO/WARN lines to stderr that some executors
    # merge into `actual`. grep -c's count is ALWAYS a single numeric-only
    # line — scan for the first such line and match against it. Never
    # substring "0" in "10" (false positive on any multi-digit count).
    if e.isdigit():
        for line in (actual or "").splitlines():
            stripped = line.strip()
            if stripped.isdigit():
                return stripped == e
        return False
    if e.lower() in ("command exits 0", "exit 0", "exit code 0"):
        return exit_code == 0
    # Text expected — substring match, but only when the command didn't crash.
    return exit_code == 0 and e in actual


# =============================================================================
# Shared pre-flight: tool availability
# =============================================================================
def verify_tools(
    executor: Any,
    tools: list[str],
    *,
    emit: Callable[[str, str], None] | None = None,
) -> tuple[list[dict[str, Any]], str | None]:
    """Probe each tool with `<tool> --version 2>&1`. Return (checks, blocking_reason).

    Generic — no per-tool special-casing. Any CLI that responds to `--version`
    (pip, npm, docker, terraform, checkov, kubectl, mvn, ...) works. First
    tool that exits non-zero produces a blocking_reason; caller returns
    PreFlightResult(ready=False, ...) with it.

    Purpose: distinguish a broken execution environment (pip corrupt, docker
    daemon down) from a bad remediation plan. When a required tool is
    missing, the fix_run is marked failed at pre-flight with a clear
    error_message instead of running the whole plan and rolling back at
    Step 4 with a generic "exit status 1".
    """
    checks: list[dict[str, Any]] = []
    for tool in tools:
        try:
            r = executor.run_command(f"{tool} --version 2>&1", timeout_s=30)
            exit_code = r.exit_code
            output = ((r.stdout or "") + (r.stderr or "")).strip()
        except Exception as e:  # noqa: BLE001 — treat any probe error as tool-unavailable
            exit_code = -1
            output = f"probe raised {type(e).__name__}: {str(e)[:200]}"

        ok = exit_code == 0 and bool(output)
        checks.append(
            {"check": "tool_available", "tool": tool, "passed": ok, "exit_code": exit_code}
        )
        if emit is not None:
            if ok:
                first_line = output.splitlines()[0][:120]
                emit("MESSAGE", f"✓ Pre-flight: {tool} available ({first_line})")
            else:
                emit("ERROR", f"✗ Pre-flight: {tool} unavailable — {output[:180] or 'no output'}")
        if not ok:
            return checks, (
                f"Required tool {tool!r} is not usable on the target instance "
                f"(exit={exit_code}). Output: {output[:400] or '(empty)'}. "
                f"Fix the environment before re-running this remediation."
            )
    return checks, None


# =============================================================================
# The interface
# =============================================================================
class BaseFixStrategy(ABC):
    """Abstract base for every fix strategy.

    Contract:
      - Methods run in order: pre_flight → backup → execute → validate.
      - If pre_flight_check.ready is False, orchestrator halts and marks
        the fix_run failed with the blocking_reason.
      - If execute() returns any StepResult with status='failed', the
        orchestrator halts + triggers rollback.
      - If validate() returns any ValidationResult with passed=False, the
        orchestrator triggers rollback (unless all failures are the
        mandatory re-scan — which is treated as a definitive negative).
      - rollback() is called exactly when execute/validate report failure
        OR when the orchestrator catches an unhandled exception. It MUST
        be idempotent — safe to run even if backup was never taken.

    Strategies own their emit_fn calls for granular tracing. The
    orchestrator emits high-level lifecycle events (started, moved to
    validating, etc.); strategies emit per-step detail.
    """

    # Human-readable strategy name for logging + trace events. Subclasses
    # override with e.g. "IaC (Terraform)".
    name: str = "base"

    # The `strategy` value that gets persisted on fix_runs.strategy
    # (constrained by DB CHECK — see migration 0053).
    # Subclasses override with one of: iac / cli / dependency / code_edit.
    strategy_key: str = "base"

    # ============================================================================
    # Method contract
    # ============================================================================

    @abstractmethod
    def pre_flight_check(self, ctx: FixContext) -> PreFlightResult:
        """Verify env2 is reachable + required tools are installed + the
        target file/resource exists. Returns PreFlightResult.ready=False
        with a blocking_reason if any check fails.

        Non-failing side effects (e.g. `terraform init` if `.terraform/`
        missing) are acceptable here.
        """
        ...

    @abstractmethod
    def backup(self, ctx: FixContext) -> BackupResult:
        """Snapshot whatever the strategy needs to roll back to.

        For IaC: cp .tf → .tf.bak-{timestamp}. For code_edit: `git branch`
        or full-file backup. For dependency: manifest backup. Returns
        BackupResult with backup_reference — persisted on fix_run.
        """
        ...

    @abstractmethod
    def execute(self, ctx: FixContext) -> list[StepResult]:
        """Run the package's remediation_steps in order.

        Each StepResult must have status set. On the first failed step,
        strategy MAY early-return the results collected so far — the
        orchestrator will detect the failure and trigger rollback.
        """
        ...

    @abstractmethod
    def validate(self, ctx: FixContext) -> list[ValidationResult]:
        """Run the package's validation_tests + the mandatory scanner
        re-scan (SA3 v2.4 hard rule 17).

        Exactly one entry MUST have is_rescan=True. If the re-scan fails,
        rollback fires.
        """
        ...

    @abstractmethod
    def rollback(self, ctx: FixContext) -> list[RollbackResult]:
        """Restore the target to its pre-fix state.

        Called by the orchestrator on failure OR by the promote-to-prod
        UI if a prod fix run needs to be undone.

        Idempotent — safe to call even if backup() was never called
        successfully. In that case return an empty list.
        """
        ...

    def rollback_succeeded(self, results: list[RollbackResult]) -> bool:
        """Whether a rollback restored the target (fix run then reads `rolled_back`).

        Default: any step succeeded. Strategies whose rollback has several
        required parts override this.
        """
        return any(r.status == "success" for r in results)

    # ============================================================================
    # Authoritative re-scan (fail-closed) — shared by strategies that opt in
    # ============================================================================
    # Strategies that set this get a pre-edit baseline re-scan from the
    # orchestrator, and must have `_executor_for(ctx)`, `_emit` and `config`.
    authoritative_baseline: bool = False

    def _rescan_timeout_s(self, ctx: FixContext) -> int:
        """Timeout for the authoritative re-scan. Strategies with slower scanners override."""
        return self.config.rescan_timeout_s  # type: ignore[attr-defined]

    def uses_authoritative_rescan(self, ctx: FixContext) -> bool:
        """Whether SA-4 judges this finding with rescan_builder instead of SA-3's command."""
        return rescan_builder.is_supported((ctx.issue or {}).get("source") or "")

    def baseline_rescan(self, ctx: FixContext) -> BaselineVerdict | None:
        """Re-scan the finding BEFORE any edit. None when not applicable.

        Turns "re-scan passed" from a one-sided reading into a before/after
        comparison: a fix is credited only if the finding was present before
        and absent after. A finding that is already absent is reported as
        such instead of being edited, judged, and rolled back.
        """
        if not self.authoritative_baseline or not self.uses_authoritative_rescan(ctx):
            return None
        executor = self._executor_for(ctx)  # type: ignore[attr-defined]
        result, verdict, stdout = self._execute_authoritative_rescan(
            ctx=ctx,
            executor=executor,
            test_name="Baseline re-scan (before edit)",
            emitted_command="",
            emitted_expected="",
            label="Baseline re-scan",
            phase="baseline",
        )
        if verdict is None or verdict.scanner_error:
            return BaselineVerdict("error", result.comparison_note or "scanner error", result)
        if not verdict.passed:
            return self._pin_baseline_instance(ctx, executor, result, verdict, stdout)

        # Absent. Only meaningful if the scanner is looking for this rule.
        issue = ctx.issue or {}
        try:
            presence = rescan_builder.build_rule_presence_check(
                source=issue.get("source") or "",
                source_vuln_id=issue.get("source_vuln_id") or "",
            )
        except rescan_builder.BuilderError as e:
            return BaselineVerdict("error", f"rule check refused: {e}", result)
        if presence is not None:
            _cmd, p_verdict = self._run_plan(ctx, executor, presence, timeout_s=60)
            if p_verdict is None or not p_verdict.passed:
                why = (p_verdict.scanner_error if p_verdict else None) or "rule check failed"
                return BaselineVerdict("error", why, result)
        unverifiable = self._package_unchanged_but_unreported(ctx, executor)
        if unverifiable:
            return BaselineVerdict("error", unverifiable, result)
        return BaselineVerdict("absent", verdict.note, result)

    def _package_unchanged_but_unreported(self, ctx: FixContext, executor: Any) -> str | None:
        """For a package finding (manifest or image) the scanner no longer reports: still vulnerable?

        Trivy's vulnerability database, not a local rule file, decides which
        ids it reports, and two scanner hosts can name one advisory
        differently (a GHSA id on one, the CVE assigned later on the other).
        "0 instances of this id" proves the finding gone only if the package
        changed. If the package is still at the scanned version and the
        scanner still reports it vulnerable under other ids, the finding
        cannot be verified either way. Returns the reason, or None when the
        absence is credible (package changed, no longer vulnerable, or the
        package is unknown so nothing more can be checked).
        """
        issue = ctx.issue or {}
        source = issue.get("source") or ""
        src = rescan_builder._normalize_source(source)  # noqa: SLF001
        image = (
            rescan_builder.image_ref_for(source, ctx.resource_name) if src != "trivy-fs" else None
        )
        if src != "trivy-fs" and not image:
            return None
        pkg = issue.get("package") if isinstance(issue.get("package"), dict) else {}
        name, scanned = (pkg or {}).get("name"), (pkg or {}).get("version")
        if not (isinstance(name, str) and isinstance(scanned, str)):
            return None
        if src == "trivy-fs" and not ctx.file_path:
            return None
        try:
            if image:
                cmd, parse = rescan_builder.build_image_package_vulns_read(
                    image=image, package=name
                )
            else:
                cmd, parse = rescan_builder.build_package_vulns_read(
                    file_path=ctx.file_path, package=name
                )
        except rescan_builder.BuilderError:
            return None
        if not validate_command(cmd, ctx.working_directory).allowed:
            return None
        try:
            r = executor.run_command(
                cmd, working_directory=ctx.working_directory, timeout_s=self._rescan_timeout_s(ctx)
            )
        except (RemoteExecError, CommandTimeoutError):
            return (
                "could not list the package's vulnerabilities on the target to confirm the absence"
            )
        vulns = parse(r.stdout or "", r.stderr or "", r.exit_code)
        if vulns is None:
            return (
                "could not list the package's vulnerabilities on the target to confirm the absence"
            )
        base = (ctx.file_path or "").rsplit("/", 1)[-1]
        still = [
            v.vuln_id
            for v in vulns
            # An image is judged as a whole; a manifest is the one file:
            # trivy names fs targets relative to the scanned directory (the
            # manifest's own), so this manifest is exactly its file name.
            if v.installed_version == scanned and (image or v.target.removeprefix("./") == base)
        ]
        if not still:
            return None
        return (
            f"the target's scanner does not report {issue.get('source_vuln_id')!r}, but "
            f"{name} is still at the scanned version {scanned} and still reported vulnerable "
            f"as {still[:5]} — the scanner databases on the scan source and the fix target "
            "likely name this advisory differently, so the finding cannot be verified"
        )

    def _run_authoritative_rescan(
        self,
        *,
        ctx: FixContext,
        executor: Any,
        test_name: str,
        emitted_command: str,
        emitted_expected: str,
    ) -> ValidationResult:
        """Run the authoritative re-scan as a validation test (fail-closed)."""
        result, _verdict, _stdout = self._execute_authoritative_rescan(
            ctx=ctx,
            executor=executor,
            test_name=test_name,
            emitted_command=emitted_command,
            emitted_expected=emitted_expected,
            label="Authoritative re-scan",
            phase="post_fix",
        )
        return result

    def _run_authoritative_rescans(
        self,
        *,
        ctx: FixContext,
        executor: Any,
        test_name: str,
        emitted_command: str,
        emitted_expected: str,
    ) -> list[ValidationResult]:
        """The authoritative re-scan, as one verdict per covered finding when they are identified.

        One re-scan. For a package whose covered findings were each identified
        at baseline (ctx.rescan_instances), each finding passes only if its own
        code no longer matches the rule; fixes that worked are kept and
        credited, the rest stay open. Otherwise one verdict, as before.
        """
        result, verdict, stdout = self._execute_authoritative_rescan(
            ctx=ctx,
            executor=executor,
            test_name=test_name,
            emitted_command=emitted_command,
            emitted_expected=emitted_expected,
            label="Authoritative re-scan",
            phase="post_fix",
        )
        instances = ctx.rescan_instances
        if not instances or verdict is None or verdict.scanner_error or result.passed:
            return [result]  # 0 matches of the rule proves every covered finding gone
        rule = (ctx.issue or {}).get("source_vuln_id") or ""
        fps = self._match_fingerprints(ctx, executor, stdout, rule)
        if fps is None:
            return [result]
        written = matches_written_by_edit(ctx.rescan_baseline_fps or [], fps)
        if written:
            note = (
                f"{result.comparison_note} | {len(written)} match(es) of the rule have code that "
                "was not there before the edit (new, or rewritten but still matching) — no "
                "covered finding can be credited"
            )
            self._emit(ctx, "ERROR", f"   ✗ {note[:400]}")  # type: ignore[attr-defined]
            return [result.model_copy(update={"comparison_note": note})]
        remaining = set(fps)
        out: list[ValidationResult] = []
        for iid, fp in instances.items():
            gone = fp not in remaining
            out.append(
                result.model_copy(
                    update={
                        "test_name": f"{test_name} — finding #{iid}",
                        "passed": gone,
                        "instance_scoped": True,
                        "judged_issue_id": iid,
                        "comparison_note": (
                            f"finding #{iid}: its code no longer matches rule {rule!r}"
                            if gone
                            else f"finding #{iid}: its code still matches rule {rule!r}"
                        ),
                    }
                )
            )
        fixed = sum(1 for v in out if v.passed)
        self._emit(  # type: ignore[attr-defined]
            ctx,
            "MESSAGE" if fixed else "ERROR",
            f"   {'✓' if fixed == len(out) else '◐' if fixed else '✗'} Per-finding verdict: "
            f"{fixed}/{len(out)} covered finding(s) fixed"
            + (
                f"; still matching: {[v.judged_issue_id for v in out if not v.passed]}"
                if fixed < len(out)
                else ""
            ),
        )
        return out

    def _execute_authoritative_rescan(
        self,
        *,
        ctx: FixContext,
        executor: Any,
        test_name: str,
        emitted_command: str,
        emitted_expected: str,
        label: str,
        phase: Literal["baseline", "post_fix"],
    ) -> tuple[ValidationResult, rescan_builder.RescanVerdict | None, str]:
        """Build, run and parse the re-scan for this finding.

        The command comes from rescan_builder (real rule file, the edited
        file, structured JSON), never from SA-3. Any builder refusal, safety
        block, exec error, crash, unparseable output or still-firing rule is
        a failed result. Returns the verdict too (None when no verdict could
        be produced) so callers can tell "scanner broken" from "still there".
        """
        issue = ctx.issue or {}
        source_vuln_id = issue.get("source_vuln_id") or ""

        def _failed(command: str, actual: str, note: str) -> ValidationResult:
            return ValidationResult(
                test_name=test_name,
                method="cli",
                command=command,
                expected=emitted_expected,
                actual=actual[:500],
                passed=False,
                is_rescan=True,
                comparison_note=note,
                judge=rescan_builder.JUDGE_TAG,
                judged_id=source_vuln_id or None,
                phase=phase,
            )

        try:
            plan = rescan_builder.build(
                source=issue.get("source") or "",
                source_vuln_id=source_vuln_id,
                file_path=ctx.file_path,
            )
        except rescan_builder.BuilderError as e:
            self._emit(ctx, "ERROR", f"   🛑 {label} refused by builder: {e}")  # type: ignore[attr-defined]
            return _failed(emitted_command, str(e), f"rescan_builder: {e}"), None, ""

        self._emit(ctx, "MESSAGE", f"   📏 {label}: {plan.notes}")  # type: ignore[attr-defined]
        timeout = self._rescan_timeout_s(ctx)
        cmd_result, verdict = self._run_plan(ctx, executor, plan, timeout_s=timeout)
        if verdict is None:
            reason = cmd_result if isinstance(cmd_result, str) else "no verdict"
            return _failed(plan.command, reason, f"{label}: {reason}"), None, ""

        stdout = cmd_result.stdout or ""
        passed = verdict.passed
        instance_scoped = False
        note = verdict.note
        if verdict.scanner_error:
            note = f"scanner_error: {verdict.scanner_error} | {verdict.note}"
        elif phase == "post_fix" and ctx.rescan_instance and not passed:
            # The rule still fires somewhere in the file. Decide for THIS
            # finding: is its code (fingerprint) still among the matches?
            fps = self._match_fingerprints(ctx, executor, stdout, source_vuln_id)
            if fps is None:
                note = (
                    f"{note} | could not fingerprint the remaining matches — judged the whole rule"
                )
            elif ctx.rescan_instance in fps:
                note = f"{note} | this finding's code still matches"
            elif ctx.rescan_baseline_fps is not None and matches_written_by_edit(
                ctx.rescan_baseline_fps, fps
            ):
                # A match whose code was not there before was written by this
                # edit: e.g. the finding rewritten but still vulnerable.
                note = (
                    f"{note} | a match of the rule has code that was not there before the edit "
                    "(new, or rewritten but still matching) — not credited"
                )
            else:
                passed = True
                instance_scoped = True
                note = (
                    f"this finding's code no longer matches rule {source_vuln_id!r}; "
                    f"{len(fps)} other match(es) of the rule remain (separate findings)"
                )
        self._emit(  # type: ignore[attr-defined]
            ctx,
            "MESSAGE" if passed else "ERROR",
            f"   {'✓' if passed else '✗'} {label} {'PASSED' if passed else 'FAILED'}: {note[:300]}",
        )
        return (
            ValidationResult(
                test_name=test_name,
                method="cli",
                command=plan.command,
                expected=f"0 matches of {source_vuln_id!r} on target",
                actual=(cmd_result.stdout or cmd_result.stderr or "")[:10000],
                passed=passed,
                duration_ms=cmd_result.duration_ms,
                is_rescan=True,
                comparison_note=note,
                judge=rescan_builder.JUDGE_TAG,
                judged_id=source_vuln_id or None,
                phase=phase,
                instance_scoped=instance_scoped,
            ),
            verdict,
            stdout,
        )

    def _pin_baseline_instance(
        self,
        ctx: FixContext,
        executor: Any,
        result: ValidationResult,
        verdict: rescan_builder.RescanVerdict,
        stdout: str,
    ) -> BaselineVerdict:
        """The rule fires before the edit. Is THIS finding one of the matches?

        A finding is identified by its code fingerprint: stamped by the scan
        source, or recorded by an earlier run that proved the target was in
        the scanned state (finding_identity). Reported line numbers are used
        only under that proof: the scan source (env1) keeps the original file
        while the fix target (env2/env3) may already have changed, so a
        reported line can hold a different match there.

        If the rule still fires but not on this finding's code, the code was
        already changed — by a sibling package, an earlier run, or anyone
        else. The finding is then already remediated, whatever the cause.
        """
        issue = ctx.issue or {}
        rule = issue.get("source_vuln_id") or ""
        if not rescan_builder.supports_fingerprints(issue.get("source") or ""):
            return BaselineVerdict("present", verdict.note, result)
        covered = batch_covered_ids(ctx.pathway)
        if len(covered) > 1:
            return self._pin_batch_instances(ctx, executor, result, verdict, stdout, rule, covered)
        key = ctx.finding_fingerprint
        if not key:
            return self._observe_scanned_state(ctx, executor, result, verdict, stdout, rule)

        ranges = rescan_builder.semgrep_rule_ranges(stdout, rule)
        fps = self._fingerprint_ranges(ctx, executor, ranges) if ranges else None
        if fps is None:
            return BaselineVerdict(
                "present",
                f"{verdict.note} (could not fingerprint the current matches — judging the whole rule)",
                result,
            )
        if key in fps.values():
            return BaselineVerdict(
                "present",
                f"{verdict.note}; this finding is one of them",
                result,
                instance=key,
                baseline_fps=tuple(fps.values()),
            )
        # The rule fires (so the scanner is looking for it), but not on this
        # finding's code: the code was already changed.
        gone = result.model_copy(
            update={
                "passed": True,
                "instance_scoped": True,
                "comparison_note": (
                    f"this finding's code no longer matches rule {rule!r} (already changed); "
                    f"{len(fps)} other match(es) of the rule remain (separate findings)"
                ),
            }
        )
        return BaselineVerdict("absent", gone.comparison_note or "", gone)

    def _observe_scanned_state(
        self,
        ctx: FixContext,
        executor: Any,
        result: ValidationResult,
        verdict: rescan_builder.RescanVerdict,
        stdout: str,
        rule: str,
    ) -> BaselineVerdict:
        """No fingerprint yet: establish one if the target is provably in the scanned state.

        Proof: the rule's current matches start on exactly the lines the scan
        reported for this rule and file. Then the reported lines are valid on
        the target, so every finding of the rule is fingerprinted at once and
        returned as a snapshot for later sibling runs. Otherwise the target
        was edited since the scan, nothing is recorded, and the whole rule is
        judged (never laxer).
        """
        whole_rule = BaselineVerdict(
            "present",
            f"{verdict.note} (finding not identifiable — judging the whole rule)",
            result,
        )
        scan_lines = sorted(set(ctx.scan_match_lines or []))
        if not scan_lines or ctx.scan_finding_line not in scan_lines:
            return whole_rule
        ranges = rescan_builder.semgrep_rule_ranges(stdout, rule)
        if not ranges:
            return whole_rule
        starts = [a for a, _b in ranges]
        if len(starts) != len(set(starts)) or sorted(starts) != scan_lines:
            return BaselineVerdict(
                "present",
                f"{verdict.note} (file differs from the scanned state: scan reported this rule "
                f"on line(s) {scan_lines}, target has it on {sorted(starts)} — judging the whole rule)",
                result,
            )
        fps = self._fingerprint_ranges(ctx, executor, ranges)
        if fps is None:
            return whole_rule
        snapshot = {a: fp for (a, _b), fp in fps.items()}
        key = snapshot.get(ctx.scan_finding_line)
        if not key:
            return whole_rule
        return BaselineVerdict(
            "present",
            f"{verdict.note}; file matches the scanned state, {len(snapshot)} finding(s) "
            f"fingerprinted — this finding is the one at line {ctx.scan_finding_line}",
            result,
            instance=key,
            snapshot=snapshot,
            baseline_fps=tuple(fps.values()),
        )

    def _pin_batch_instances(
        self,
        ctx: FixContext,
        executor: Any,
        result: ValidationResult,
        verdict: rescan_builder.RescanVerdict,
        stdout: str,
        rule: str,
        covered: list[int],
    ) -> BaselineVerdict:
        """A package covering several findings of this rule: identify each one, or judge the rule.

        Each covered finding is identified by its fingerprint (stamped by the
        scan or recorded earlier) or, when the target is proven to be in the
        scanned state, by the line the scan reported. If every one is
        identified, the post-edit re-scan judges each finding on its own; if
        any is not, the whole rule is judged (every match must be gone).
        """
        whole_rule = BaselineVerdict(
            "present",
            f"{verdict.note} (package covers {len(covered)} findings of this rule in this "
            "file — judging the whole rule: every match must be gone)",
            result,
        )
        ranges = rescan_builder.semgrep_rule_ranges(stdout, rule)
        fps = self._fingerprint_ranges(ctx, executor, ranges) if ranges else None
        if fps is None:
            return whole_rule
        starts = [a for a, _b in ranges or []]
        scan_lines = sorted(set(ctx.scan_match_lines or []))
        in_scanned_state = (
            bool(scan_lines) and len(starts) == len(set(starts)) and sorted(starts) == scan_lines
        )
        by_line = {a: fp for (a, _b), fp in fps.items()}
        known = {int(f["issue_id"]): f for f in ctx.covered_findings or [] if "issue_id" in f}
        instances: dict[int, str] = {}
        for iid in covered:
            f = known.get(iid) or {}
            fp = f.get("fingerprint")
            if not fp and in_scanned_state and f.get("line") in by_line:
                fp = by_line[f["line"]]
            if not fp:
                return whole_rule  # one finding cannot be told apart: never guess
            instances[iid] = fp
        current = set(fps.values())
        present = [iid for iid, fp in instances.items() if fp in current]
        if not present:
            gone = result.model_copy(
                update={
                    "passed": True,
                    "instance_scoped": True,
                    "comparison_note": (
                        f"the code of all {len(covered)} covered findings no longer matches "
                        f"rule {rule!r} (already changed); {len(current)} other match(es) remain"
                    ),
                }
            )
            return BaselineVerdict("absent", gone.comparison_note or "", gone)
        return BaselineVerdict(
            "present",
            f"{verdict.note}; package covers {len(covered)} findings of this rule, each "
            f"identified by its code — {len(present)} present now; each is judged on its own",
            result,
            # Only findings present now: one already gone was not fixed by this edit.
            instances={iid: instances[iid] for iid in present},
            snapshot=by_line if in_scanned_state else None,
            baseline_fps=tuple(fps.values()),
        )

    def _match_fingerprints(
        self, ctx: FixContext, executor: Any, stdout: str, rule: str
    ) -> list[str] | None:
        """Fingerprints of every current match of `rule`. None if any cannot be read."""
        ranges = rescan_builder.semgrep_rule_ranges(stdout, rule)
        if ranges is None:
            return None
        if not ranges:
            return []
        fps = self._fingerprint_ranges(ctx, executor, ranges)
        return None if fps is None else list(fps.values())

    def _fingerprint_ranges(
        self, ctx: FixContext, executor: Any, ranges: list[tuple[int, int]]
    ) -> dict[tuple[int, int], str] | None:
        """Fingerprint line ranges of the target file on the box (hashes only)."""
        if not ctx.file_path:
            return None
        cmd, parser = rescan_builder.build_fingerprint_read(ctx.file_path, ranges)
        if not validate_command(cmd, ctx.working_directory).allowed:
            return None
        try:
            r = executor.run_command(cmd, working_directory=ctx.working_directory, timeout_s=60)
        except (RemoteExecError, CommandTimeoutError):
            return None
        return parser(r.stdout or "", r.stderr or "", r.exit_code)

    def _run_plan(
        self,
        ctx: FixContext,
        executor: Any,
        plan: rescan_builder.RescanPlan,
        *,
        timeout_s: int,
    ) -> tuple[Any, rescan_builder.RescanVerdict | None]:
        """Safety-check and run a builder plan. Returns (result, verdict).

        On a safety block or exec error returns (reason_str, None): there is
        no verdict, and callers must treat that as a failure.
        """
        safety = validate_command(plan.command, ctx.working_directory)
        if not safety.allowed:
            reason = f"safety blocked: {safety.reason}"
            self._emit(ctx, "ERROR", f"   🛑 {reason}")  # type: ignore[attr-defined]
            return reason, None
        try:
            cmd_result = executor.run_command(
                plan.command,
                working_directory=ctx.working_directory,
                timeout_s=timeout_s,
            )
        except (RemoteExecError, CommandTimeoutError) as e:
            reason = f"exec error: {type(e).__name__}: {str(e)[:200]}"
            self._emit(ctx, "ERROR", f"   ✗ {reason}")  # type: ignore[attr-defined]
            return reason, None
        verdict = plan.parser(
            cmd_result.stdout or "", cmd_result.stderr or "", cmd_result.exit_code
        )
        return cmd_result, verdict

    # ============================================================================
    # Convenience — subclasses generally shouldn't override
    # ============================================================================

    def __repr__(self) -> str:  # pragma: no cover
        return f"<{self.__class__.__name__}(name={self.name!r})>"
