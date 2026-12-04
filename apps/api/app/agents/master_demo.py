"""Master — DEMO orchestrator.

LangGraph shape:
  START → load_context → sample → enrich → remediate → fix → summarize → END

The demo pipeline seeds `demo.issues` by SAMPLING 1 issue per family from
real -ec2 issues in `public.issues` (see sample_from_real.py). Enrichment,
remediation (SA3), and execution (SA4) then run against those copied rows,
isolated in demo schema.

Differences vs real master.py:
  - No planning step — fixed sequence, no LLM plan needed.
  - No FETCH step — real fetch already ran and populated public.issues with
    -ec2 sources; the demo just samples from those.
  - Adds a REMEDIATE step (via planner_demo) after enrichment.
  - Adds a FIX step (Sub-Agent 4) after remediation — auto-chained per
    settings.fixer_auto_chain. Runs against env2 via SSM RunCommand.
  - All state reads/writes go through demo.* (via supabase_admin_demo()).

Run entry: run_demo_master(run_id) — mirrors run_master().
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from ..config import settings
from ..db import supabase_admin, supabase_admin_demo
from .fixer.strategies.rescan_builder import rule_ids_match
from .remediation import planner_demo
from .sample_from_real import sample_and_copy_ec2_issues
from .sub_agent_2_demo import run_demo_enrich
from .trace_demo import RunCancelledError, emit_trace_demo, is_cancellation_requested_demo


# Regex helpers for honest per-check counting. A rescan is either NARROW
# (filters to a specific check_id / rule_id) or BROAD (runs the whole
# scanner and asserts zero total findings). Only NARROW rescans can be
# credited to a specific finding; BROAD rescans credit all findings in the
# batch when they pass. Everything else (a rescan that doesn't fit either
# shape) is treated conservatively as NARROW-with-unknown-target and does
# not credit any specific finding beyond 1.
_NARROW_CHECK_FLAG = re.compile(r"--check(?:-id)?[\s=]+([A-Za-z0-9_.\-/]+)")
_NARROW_GREP = re.compile(r"grep\s+-c\s+['\"]([A-Za-z0-9_.\-/:]+)['\"]")
# Broad-rescan signal: no --check filter AND no grep-for-specific-id.
# Presence of `failed_checks": []` or `"failed": 0` in the command (or
# expected) indicates whole-file assertion.
_BROAD_ASSERT = re.compile(r'failed(?:_checks)?["\']?\s*[:=]\s*(?:\[\s*\]|0)')


def _lookup_check_ids(sb_demo, issue_ids: list[int]) -> dict[int, str]:
    """Look up each issue's check_id / rule_id from demo.issues.

    Returns {issue_id: check_id_string}. Missing/unresolvable issues are
    omitted — caller treats absence as "no known check_id, cannot credit".

    Uses source_vuln_id (the canonical field), falling back to
    raw_findings.raw's check_id/rule_id fields when the normalized field
    is null. Batched in one IN query — cheap.
    """
    if not issue_ids:
        return {}
    try:
        resp = (
            sb_demo.table("issues")
            .select("id, source_vuln_id, raw_finding_id")
            .in_("id", issue_ids)
            .execute()
        )
    except Exception:  # noqa: BLE001
        return {}
    issue_rows = resp.data or []

    # First pass: try source_vuln_id (normalized). Track which need raw fallback.
    result: dict[int, str] = {}
    need_raw: list[int] = []
    for row in issue_rows:
        cid = row.get("source_vuln_id")
        if cid:
            result[int(row["id"])] = str(cid)
        elif row.get("raw_finding_id") is not None:
            need_raw.append(int(row["raw_finding_id"]))

    # Second pass: raw_findings.raw for the fallback set
    if need_raw:
        try:
            raw_resp = (
                supabase_admin()
                .table("raw_findings")
                .select("id, raw")
                .in_("id", need_raw)
                .execute()
            )
            raw_by_id = {r["id"]: (r.get("raw") or {}) for r in (raw_resp.data or [])}
            # Re-loop issue rows to map fallback
            for row in issue_rows:
                if int(row["id"]) in result:
                    continue
                raw = raw_by_id.get(row.get("raw_finding_id"))
                if not raw:
                    continue
                cid = (
                    raw.get("check_id")
                    or raw.get("rule_id")
                    or (raw.get("Vulnerability") or {}).get("VulnerabilityID")
                )
                if cid:
                    result[int(row["id"])] = str(cid)
        except Exception:  # noqa: BLE001, S110
            pass

    return result


def _rescan_covers_check_ids(cmd: str, expected: str = "") -> tuple[set[str], bool]:
    """Inspect a rescan command and return (narrow_check_ids, is_broad).

    - narrow_check_ids: set of check_id / rule_id strings the command
      explicitly filters to. Empty set if none detected.
    - is_broad: True if the command asserts absence of ALL findings on the
      target (whole-file scan without narrowing, expecting zero total).

    Both can be non-empty simultaneously — a command that runs the scanner
    with --check X AND asserts zero total counts as narrow to X.
    """
    text = (cmd or "") + " " + (expected or "")
    narrow: set[str] = set()
    narrow.update(_NARROW_CHECK_FLAG.findall(text))
    narrow.update(_NARROW_GREP.findall(text))
    is_broad = bool(_BROAD_ASSERT.search(text)) and not narrow
    return narrow, is_broad


def _credit_findings(
    passed_rescans: list[dict],
    covered_ids: list[int],
    check_id_by_issue: dict[int, str],
    *,
    primary_issue_id: int | None = None,
) -> tuple[list[int], list[int]]:
    """Split a package's findings into (fixed, unaddressed) by re-scan coverage.

    A finding is credited only when a PASSING post-fix re-scan judged its own
    rule / CVE, or asserted the whole target clean. Re-scans built by SA-4
    carry the judged id as structured data (`judged_id`, `phase`); older
    results are read from the command text. A baseline result never credits
    a fix: it ran before any edit. A per-finding (instance-scoped) pass is
    about the package's own finding only: other matches of the same rule are
    still open, so they are not credited.
    """
    narrow_ids: set[str] = set()
    judged_ids: set[str] = set()
    instance_credited: set[int] = set()
    broad = False
    for rs in passed_rescans:
        if rs.get("phase") == "baseline":
            continue
        if rs.get("instance_scoped"):
            # A verdict about one finding credits that finding only: the one
            # it names (a package covering several), else the primary.
            target = rs.get("judged_issue_id") or primary_issue_id
            if target is not None:
                instance_credited.add(int(target))
            continue
        if rs.get("judged_id"):
            judged_ids.add(rs["judged_id"])
            continue
        ids, is_broad = _rescan_covers_check_ids(
            rs.get("command", "") or "", rs.get("expected", "") or ""
        )
        narrow_ids |= ids
        broad = broad or is_broad
    fixed: list[int] = []
    unaddressed: list[int] = []
    for cid in covered_ids:
        check = check_id_by_issue.get(cid)
        credited = (
            broad
            or cid in instance_credited
            or (
                check is not None
                and (check in narrow_ids or any(rule_ids_match(check, j) for j in judged_ids))
            )
        )
        (fixed if credited else unaddressed).append(cid)
    return fixed, unaddressed


_EDIT_PATH_RE = re.compile(r"EDIT_PATH='([^']+)'")
# The image a `docker build -t <ref>` produced: an image fix changes the image
# even when its Dockerfile edit was a shell command rather than #EDIT_FILE.
_DOCKER_BUILD_TAG_RE = re.compile(r"\bdocker\s+build\b[^\n&;|]*?\s(?:-t|--tag)[\s=]+([^\s'\"]+)")


def _changed_keys(command: str) -> list[str]:
    """What a successful step changed: edited file paths and rebuilt image tags."""
    return _EDIT_PATH_RE.findall(command or "") + [
        f"image:{t}" for t in _DOCKER_BUILD_TAG_RE.findall(command or "")
    ]


def _set_package_status(sb, package_id, status: str | None) -> None:
    """Best-effort sync of remediation_packages.status (constraint-safe, never raises)."""
    if not status or not package_id:
        return
    try:
        sb.table("remediation_packages").update({"status": status}).eq("id", package_id).execute()
    except Exception:  # noqa: BLE001, S110 — UI sync only; the fix_run row is the record
        pass


# fix_runs.status -> remediation_packages.status for a finished fix run.
_FIX_RUN_TO_PACKAGE_STATUS = {
    "success": "fixed",
    "rolled_back": "rolled_back",
    "failed": "fix_failed",
}


def _plan_went_stale(step_results: list[dict]) -> bool:
    """True when an edit was skipped because its text was no longer in the file."""
    return any(
        (
            s.get("status") in ("skipped", "failed")
            and "EDIT_PATH=" in (s.get("command") or "")
            and "old_text no longer present" in (s.get("stderr") or "") + (s.get("stdout") or "")
        )
        or (
            # ImageStrategy: an in-place shell edit of the Dockerfile that
            # matched nothing (it hashes the file around the command).
            s.get("status") == "skipped"
            and "edit changed nothing: the text it replaces is not in" in (s.get("stdout") or "")
        )
        for s in step_results
    )


def _resolved_by_earlier_package(pkg: dict, changed_by_pkg: dict[str, list[int]]) -> list[int]:
    """Earlier packages of this run that changed a file this package targets, in run order.

    All of them are named: which one removed this finding's code is not
    recorded, only that the file changed and the finding is gone.
    """
    from .remediation.plan_validators import edit_target_paths  # noqa: PLC0415

    try:
        paths = set(edit_target_paths(pkg))
    except Exception:  # noqa: BLE001 — unreadable plan: cannot attribute
        return []
    for pw in pkg.get("pathways") or []:
        for st in (pw or {}).get("remediation_steps") or []:
            text = st.get("step", "") if isinstance(st, dict) else str(st)
            paths.update(f"image:{t}" for t in _DOCKER_BUILD_TAG_RE.findall(text or ""))
    out: list[int] = []
    for p in sorted(paths):
        for pid in changed_by_pkg.get(p, []):
            if pid not in out:
                out.append(pid)
    return out


def _is_no_change_run(
    status: str, step_results: list[dict], validation_results: list[dict]
) -> bool:
    """True when SA-4 found the finding already gone before editing and changed nothing."""
    return (
        status == "success"
        and not step_results
        and any(v.get("phase") == "baseline" and v.get("passed") for v in validation_results)
    )


class DemoMasterState(TypedDict, total=False):
    run_id: str
    # ID of the linked real agent_run whose -ec2 output feeds sampling.
    # Optional — None means "sample across all -ec2 issues in the DB."
    real_run_id: str | None
    # Human-in-the-loop mode: when True the pipeline stops after Sub-Agent 3
    # persists remediation packages, marks each package as awaiting_approval,
    # and does NOT auto-dispatch Sub-Agent 4. Approval happens per-package
    # via /admin/remediation-packages/demo/{id}/approve, which kicks off
    # the fixer for that single package in the background.
    hitl: bool
    # HITL v2 (post-fix review): when True, SA-3 persists packages with
    # `review_required=True`. SA-4 then pauses after successful validate,
    # captures a unified diff of the file it changed, and packages flip
    # to `awaiting_review` for human approve/reject on the Remediation
    # page. Independent of `hitl` — you can mix v1 (pre-fix approve)
    # with v2 (post-fix review) or use either on its own.
    hitl_review: bool
    # HITL v2 Git-native (Phase B, side experiment): when True, SA-3 flags
    # packages with `git_native_review=True`. The orchestrator's early
    # branch clones the target GitHub repo, edits in the working tree,
    # commits, pushes, and opens a real PR — bypassing env2 entirely.
    hitl_git_review: bool
    # Optional override for per-scanner sampling cap. HITL default = 5.
    # None keeps the standard _SOURCE_SCOOPS values (auto-demo behavior).
    per_scanner_cap: int | None
    sample_result: dict
    enrich_result: dict
    remediation_result: dict
    fix_result: dict
    error_message: str | None


def _load_context_node(state: DemoMasterState) -> dict:
    """Mark demo run as running, emit start trace."""
    run_id = state["run_id"]
    sb = supabase_admin_demo()

    # The agent_runs row is created by the endpoint before graph invoke,
    # so this only flips status. If it doesn't exist yet, still emit trace.
    sb.table("agent_runs").update({"status": "running"}).eq("run_id", run_id).execute()

    emit_trace_demo(
        run_id,
        "master",
        "DISPATCH",
        "Demo pipeline started: sample -ec2 → remediate → fix (enrichment skipped — already done in real pipeline)",
    )
    return {
        "sample_result": {},
        "enrich_result": {},
        "remediation_result": {},
        "fix_result": {},
    }


def _sample_node(state: DemoMasterState) -> dict:
    """Sample 1 real -ec2 issue per family and copy into demo.issues.

    If state.real_run_id is set, only samples from that specific real fetch's
    output — prevents pulling in unrelated stale -ec2 rows.
    """
    run_id = state["run_id"]
    real_run_id = state.get("real_run_id")
    if is_cancellation_requested_demo(run_id):
        raise RunCancelledError("Demo run cancelled before sampling")

    per_scanner_cap = state.get("per_scanner_cap")
    emit_trace_demo(run_id, "master", "MESSAGE", "Dispatching to Sample-from-real")
    result = sample_and_copy_ec2_issues(
        run_id, real_run_id=real_run_id, per_scanner_cap=per_scanner_cap
    )
    emit_trace_demo(
        run_id,
        "master",
        "MESSAGE",
        f"Received SAMPLE_DONE — {result.get('sampled', 0)} real -ec2 issue(s) "
        f"copied into demo.issues (families found: {result.get('families_found', [])})",
    )
    return {"sample_result": result}


def _enrich_node(state: DemoMasterState) -> dict:
    """Sub-Agent 2 demo — enrich the demo issues."""
    run_id = state["run_id"]
    if is_cancellation_requested_demo(run_id):
        raise RunCancelledError("Demo run cancelled before enrichment")

    emit_trace_demo(run_id, "master", "MESSAGE", "Dispatching to Sub-Agent 2 (demo)")
    result = run_demo_enrich(run_id)
    emit_trace_demo(
        run_id,
        "master",
        "MESSAGE",
        f"Received ENRICH_DONE — {result.get('enriched', 0)} issue(s) enriched "
        f"(EPSS: {result.get('epss_hits', 0)}, "
        f"KEV: {result.get('kev_hits', 0)}, "
        f"NVD: {result.get('nvd_hits', 0)})",
    )
    return {"enrich_result": result}


def _remediate_node(state: DemoMasterState) -> dict:
    """Sub-Agent 3 demo — generate + persist RemediationPackages."""
    run_id = state["run_id"]
    if is_cancellation_requested_demo(run_id):
        raise RunCancelledError("Demo run cancelled before remediation")

    emit_trace_demo(run_id, "master", "MESSAGE", "Dispatching to Sub-Agent 3 (demo)")
    result = planner_demo.run_demo_remediation(
        run_id,
        hitl=bool(state.get("hitl")),
        hitl_review=bool(state.get("hitl_review")),
        hitl_git_review=bool(state.get("hitl_git_review")),
    )
    emit_trace_demo(
        run_id,
        "master",
        "MESSAGE",
        f"Received REMEDIATE_DONE — {result.get('persisted', 0)} package(s) persisted",
    )

    # HITL mode: flag every package generated by THIS demo run as pending
    # approval so the Remediation page shows Approve/Reject buttons. SA-4
    # does NOT auto-run in HITL mode — approval per-package triggers it.
    # Any HITL variant (pre-fix approval, post-fix review, git PR) means a
    # human is in the loop → surface as "Manual" in the Remediation UI.
    _hitl_any = bool(state.get("hitl") or state.get("hitl_review") or state.get("hitl_git_review"))
    if _hitl_any:
        try:
            sb_demo = supabase_admin_demo()
            _update: dict = {"approval_required": "single_approver"}
            # Pre-fix HITL also pauses the pipeline → mark awaiting_approval.
            # Post-fix review modes don't pause SA-4; don't flip status.
            if state.get("hitl"):
                _update["status"] = "awaiting_approval"
            sb_demo.table("remediation_packages").update(_update).eq(
                "agent_run_id", run_id
            ).execute()
            emit_trace_demo(
                run_id,
                "master",
                "MESSAGE",
                f"👤 HITL mode — {result.get('persisted', 0)} package(s) marked "
                "awaiting_approval. Pipeline paused. Approve/Reject each in the "
                "Remediation page to trigger Sub-Agent 4 per package.",
            )
        except Exception as e:  # noqa: BLE001
            emit_trace_demo(
                run_id,
                "master",
                "ERROR",
                f"HITL package flagging failed ({type(e).__name__}: {e}) — packages "
                "persisted but approval_required not set; user may need to approve manually.",
            )

    return {"remediation_result": result}


def _fix_node(state: DemoMasterState) -> dict:
    """Sub-Agent 4 demo — auto-chained execution of every persisted package.

    Runs the fixer once per remediation_package created by this demo run.
    Sequential (one at a time) because env2 + terraform state can't be
    raced in parallel — see FixerConfig.allow_concurrent_runs.

    Two config toggles govern behavior:
      settings.fixer_auto_chain      — when False, skip the fixer entirely
                                        (useful pre-env2 provisioning)
      settings.fixer_env2_instance_id — when empty, skip + emit a warning
                                        (fail-soft, don't halt demo)
    """
    run_id = state["run_id"]
    if is_cancellation_requested_demo(run_id):
        raise RunCancelledError("Demo run cancelled before fix stage")

    # HITL mode: SA-4 must NOT auto-run here. The Remediation page's
    # Approve/Reject buttons drive per-package fixer dispatch (via the
    # /admin/remediation-packages/demo/{id}/approve endpoint's background task).
    if state.get("hitl"):
        emit_trace_demo(
            run_id,
            "master",
            "MESSAGE",
            "⏸ HITL mode — skipping auto-dispatch of Sub-Agent 4. "
            "Fixer will run per-package once approved in the Remediation page.",
        )
        return {"fix_result": {"skipped": True, "reason": "hitl_awaiting_approval"}}

    # Toggle 1 — auto-chain off?
    if not settings.fixer_auto_chain:
        emit_trace_demo(
            run_id,
            "master",
            "MESSAGE",
            "Skipping Sub-Agent 4 — settings.fixer_auto_chain is False",
        )
        return {"fix_result": {"skipped": True, "reason": "auto_chain_disabled"}}

    # Toggle 2 — no env2 configured?
    if not settings.fixer_env2_instance_id:
        emit_trace_demo(
            run_id,
            "master",
            "MESSAGE",
            "Skipping Sub-Agent 4 — FIXER_ENV2_INSTANCE_ID not set (env2 not provisioned yet)",
        )
        return {"fix_result": {"skipped": True, "reason": "env2_not_configured"}}

    # Load packages this demo run just persisted
    sb = supabase_admin_demo()
    pkg_rows = (
        sb.table("remediation_packages")
        # `pathways` needed so we can read the per-batch covered_issue_ids
        # marker persisted in pathway.considerations for findings-level counts.
        .select("id, family, issue_id, pathways, review_required")
        .eq("agent_run_id", run_id)
        .execute()
        .data
        or []
    )

    if not pkg_rows:
        emit_trace_demo(
            run_id,
            "master",
            "MESSAGE",
            "Skipping Sub-Agent 4 — no packages to fix (upstream stage produced none)",
        )
        return {"fix_result": {"skipped": True, "reason": "no_packages"}}

    emit_trace_demo(
        run_id,
        "master",
        "MESSAGE",
        f"Dispatching to Sub-Agent 4 (demo) — {len(pkg_rows)} package(s) to fix on env2",
    )

    # Import lazily so the demo module doesn't force the SA4 dependency graph
    # to import at module-load time (kept the fixer package light for tests).
    from .fixer import run_fixer  # noqa: PLC0415

    fix_runs: list[dict] = []
    succeeded = 0
    partial = 0
    no_fix_needed_count = 0
    failed = 0
    rolled_back = 0
    # Findings-level counts — one package may cover multiple findings when
    # per-file batching kicks in.
    findings_covered = 0
    findings_fixed = 0
    findings_remain = 0
    # findings_no_fix_needed: file is already clean OR KB adapter's literals
    # didn't match this file. Not counted as fixed (we did nothing) and not
    # as remaining (validation passed) — third bucket for honest reporting.
    findings_no_fix_needed = 0
    # Findings whose package changed nothing because an earlier package in
    # this run had already changed their file and SA-4's re-scan before
    # editing shows them gone. Verified by the scanner, fixed in this run.
    findings_resolved_by_other = 0
    # Findings a package covering several judged one by one and found still
    # matching, while its other fixes were verified and kept.
    findings_still_open = 0
    all_still_open_ids: list[int] = []
    changed_by_pkg: dict[str, list[int]] = {}  # file path -> packages that changed it
    # findings_unaddressed: package ran successfully AND validation passed,
    # BUT the passing re-scans don't cover THIS specific finding's check_id.
    # Retry phase (below) will resubmit each as a singleton to give it its
    # own KB replay + fix attempt. Remaining unaddressed after retry = truly
    # couldn't be fixed.
    findings_unaddressed = 0
    # Per-issue tracking so the retry phase knows which specific findings to
    # resubmit as singletons. Populated during the batch loop, drained by
    # the retry phase.
    all_unaddressed_ids: list[int] = []
    # findings from rolled-back packages get a fresh singleton attempt too —
    # each retry generates a NEW SA-3 package (may compose differently, may
    # hit a KB entry captured earlier in this run), runs on a pristine file
    # (previous rollback restored it), and gets a real scanner rescan. No
    # cycle risk — retry outcomes never re-populate this list.
    all_rolled_back_ids: list[int] = []

    # -----------------------------------------------------------------------
    # Pre-scan: extract each package's covered_issue_ids and bulk-lookup
    # every finding's check_id in one round-trip. This lets the credit logic
    # below check "does THIS finding's check_id have a passing rescan?" —
    # the honest per-finding rule that avoids both over- and under-counting.
    # -----------------------------------------------------------------------
    pkg_covered_ids: dict[int, list[int]] = {}
    for _pkg in pkg_rows:
        _ids: list[int] = []
        try:
            for _pw in _pkg.get("pathways") or []:
                for _note in _pw.get("considerations") or []:
                    if isinstance(_note, str) and _note.startswith("__batch_covered_ids__:"):
                        _ids_str = _note.split(":", 1)[1]
                        _ids = [
                            int(x.strip())
                            for x in _ids_str.split(",")
                            if x.strip().lstrip("-").isdigit()
                        ]
                        break
                if _ids:
                    break
        except Exception:  # noqa: BLE001, S110
            pass
        # Singleton fallback — package covers its own primary issue_id
        if not _ids and _pkg.get("issue_id") is not None:
            _ids = [int(_pkg["issue_id"])]
        pkg_covered_ids[int(_pkg["id"])] = _ids

    _all_covered_flat = list({i for ids in pkg_covered_ids.values() for i in ids})
    check_id_by_issue = _lookup_check_ids(sb, _all_covered_flat)

    # Per-issue raw-duplicate count (migration 0046). Each surviving demo.issue
    # may represent N raw scanner findings that the sampler collapsed. Multiply
    # fixed/rolled_back/no-fix-needed credit by this count so the end-of-run
    # summary sums to the raw scanner finding count, not the post-dedup count.
    dup_count_by_issue: dict[int, int] = {}
    if _all_covered_flat:
        try:
            _dup_rows = (
                sb.table("issues")
                .select("id,raw_duplicate_count")
                .in_("id", _all_covered_flat)
                .execute()
                .data
                or []
            )
            dup_count_by_issue = {
                int(r["id"]): max(1, int(r.get("raw_duplicate_count") or 1)) for r in _dup_rows
            }
        except Exception:  # noqa: BLE001 — pre-0046 schemas have no column; fall back to 1 per issue
            dup_count_by_issue = {}

    def _dup(iss_id: int) -> int:
        return dup_count_by_issue.get(int(iss_id), 1)

    def _dup_sum(iss_ids: list[int]) -> int:
        return sum(_dup(i) for i in iss_ids)

    for pkg in pkg_rows:
        if is_cancellation_requested_demo(run_id):
            raise RunCancelledError("Demo run cancelled during fix stage")

        # Use the pre-scanned covered_ids for this package
        covered_ids_list = pkg_covered_ids.get(int(pkg["id"]), [])
        # pkg_findings credits each covered issue by its raw-duplicate count
        # (default 1 per issue) so counters sum to raw-finding totals, not
        # post-dedup totals.
        pkg_findings = _dup_sum(covered_ids_list) or 1

        # Flip package status to `ready_for_execution` BEFORE calling SA-4
        # so the Remediation page reflects "this one is being worked on now"
        # instead of staying at `awaiting_approval` until the fix finishes.
        # Terminal status (fixed/rolled_back/fix_failed) is written after
        # the fix_run completes (see block below). Constraint-safe: fails
        # silently if migration 0035 hasn't landed for demo (rare).
        try:
            sb.table("remediation_packages").update({"status": "ready_for_execution"}).eq(
                "id", pkg["id"]
            ).execute()
        except Exception:  # noqa: BLE001, S110
            pass

        try:
            fix_run_id = run_fixer(
                pkg["id"],
                agent_run_id=run_id,
                sb=sb,
                emit_fn=emit_trace_demo,
                environment="sandbox",
            )
        except Exception as e:  # noqa: BLE001
            emit_trace_demo(
                run_id,
                "master",
                "ERROR",
                f"Sub-Agent 4 dispatch failed for package #{pkg['id']}: "
                f"{type(e).__name__}: {str(e)[:200]}",
            )
            failed += 1
            findings_covered += pkg_findings
            findings_remain += pkg_findings
            fix_runs.append({"package_id": pkg["id"], "status": "dispatch_failed"})
            continue

        # Read back final status + validation + step results.
        # step_results is needed to detect "no_fix_needed" — when 0 structured
        # edits actually applied but validation passed anyway (the phantom-
        # success case caused by KB adapter blind-copying literals).
        row = (
            sb.table("fix_runs")
            .select("id, status, validation_results, step_results")
            .eq("id", fix_run_id)
            .limit(1)
            .execute()
            .data
            or []
        )
        row_data = row[0] if row else {}
        status_raw = row_data.get("status", "unknown")
        vresults = row_data.get("validation_results") or []
        sresults = row_data.get("step_results") or []
        rescans = [v for v in vresults if v.get("is_rescan")]
        passed_rescans = [v for v in rescans if v.get("passed")]

        # Count structured EDIT_FILE steps that actually landed (exit_code=0
        # and the command was a structured edit — identified by the EDIT_PATH=
        # env-var prefix our base64 executor uses).
        successful_edits = sum(
            1
            for s in sresults
            if s.get("status") == "success" and "EDIT_PATH=" in (s.get("command") or "")
        )
        # Total structured edits attempted (regardless of outcome)
        attempted_edits = sum(1 for s in sresults if "EDIT_PATH=" in (s.get("command") or ""))

        # Reclassify status. Priority order matters:
        #   1) partial_success — mixed re-scan outcomes (some fixed some not)
        #   2) no_fix_needed — 0 edits actually applied AND validation passes
        #      (KB adapter picked wrong literals OR file was already clean)
        #   3) success / rolled_back / failed — unchanged
        if _is_no_change_run(status_raw, sresults, vresults):
            # SA-4's baseline re-scan showed the finding already gone, so it
            # made no change (e.g. a sibling package fixed the same rule).
            status = "no_fix_needed"
        elif (
            status_raw == "success" and len(rescans) > 1 and 0 < len(passed_rescans) < len(rescans)
        ):
            status = "partial_success"
        elif status_raw == "success" and attempted_edits > 0 and successful_edits == 0:
            status = "no_fix_needed"
        else:
            status = status_raw

        findings_covered += pkg_findings
        fix_runs.append({"package_id": pkg["id"], "fix_run_id": fix_run_id, "status": status})

        # Files this run actually changed, and by which package: a later
        # package whose finding is then already gone was resolved by that
        # change, not "already clean" before the run.
        resolved_by: list[int] = []
        if status in ("success", "partial_success"):
            for s in sresults:
                if s.get("status") == "success":
                    for path in _changed_keys(s.get("command") or ""):
                        ids = changed_by_pkg.setdefault(path, [])
                        if int(pkg["id"]) not in ids:
                            ids.append(int(pkg["id"]))
        elif status == "no_fix_needed":
            resolved_by = _resolved_by_earlier_package(pkg, changed_by_pkg)
            if resolved_by:
                who = (
                    f"package #{resolved_by[0]}'s fix"
                    if len(resolved_by) == 1
                    else "changes from packages " + ", ".join(f"#{i}" for i in resolved_by)
                )
                how = (
                    "SA-4's re-scan before editing shows the finding gone"
                    if _is_no_change_run(status_raw, sresults, vresults)
                    else "none of its own edits applied, and SA-4's re-scan shows the finding gone"
                )
                emit_trace_demo(
                    run_id,
                    "master",
                    "MESSAGE",
                    f"✅ Package #{pkg['id']}: resolved by {who} in this run — {how}",
                )

        # Sync package.status → fix outcome so the Remediation page reflects
        # per-package progress as SA-4 churns through the queue. Without this
        # the UI shows all N packages stuck at `awaiting_approval` until the
        # whole run finishes. Constraint-safe: if migration 0039 hasn't been
        # applied, the update silently falls back to leaving the current
        # status (fix outcome is still visible via fix_runs join).
        _FIX_TO_PACKAGE_STATUS = {
            "success": "fixed",
            "partial_success": "fixed",
            "rolled_back": "rolled_back",
            "failed": "fix_failed",
            "no_fix_needed": "fixed",
        }
        _new_pkg_status = _FIX_TO_PACKAGE_STATUS.get(status)
        # HITL v2 override: a package created with review_required=True doesn't
        # go straight to `fixed` on success — it goes to `awaiting_review`
        # so a human can approve or reject the captured diff. Rollback +
        # failure paths are unaffected (nothing to review if the fix didn't
        # land). See design doc: Post-Fix Review Modes, Approach A.
        #
        # Note: git_native_review packages DO flip to `fixed` here — the
        # sandbox already applied + verified the fix on env2, and the
        # Verified-PR hook (orchestrator._run_lifecycle) opens the mirror
        # PR as a bonus artifact, not a review gate.
        if _new_pkg_status == "fixed" and bool(pkg.get("review_required")):
            _new_pkg_status = "awaiting_review"
        if _new_pkg_status:
            try:
                sb.table("remediation_packages").update({"status": _new_pkg_status}).eq(
                    "id", pkg["id"]
                ).execute()
            except Exception as _e:  # noqa: BLE001
                _err = str(_e)
                if "remediation_packages_status_check" not in _err and "23514" not in _err:
                    pass  # transient DB sync — not surfaced to client trace

        # Honest per-finding coverage: for each covered_id, check if ITS
        # check_id has a passing re-scan. A single rescan for
        # `hardcoded-secret-key` credits ALL findings that share that rule_id
        # in the batch (the file was scanned and returned 0 hits for that
        # rule). A rescan for CKV_AWS_21 credits ONLY the findings with that
        # exact check_id. A broad rescan (whole-file, asserting zero total
        # failures) credits every covered_id in the batch.
        fixed_ids_here, unaddressed_ids_here = _credit_findings(
            passed_rescans,
            covered_ids_list,
            check_id_by_issue,
            primary_issue_id=pkg.get("issue_id"),
        )

        if status == "success":
            succeeded += 1
            findings_fixed += _dup_sum(fixed_ids_here)
            findings_unaddressed += _dup_sum(unaddressed_ids_here)
            # Only queue unaddressed findings for retry when this was a
            # real batch. See gating rationale on the rolled_back branch
            # below. Singleton unaddressed → nothing structural to gain
            # by re-planning; just accept and report honestly.
            if len(covered_ids_list) > 1:
                all_unaddressed_ids.extend(unaddressed_ids_here)
        elif status == "partial_success":
            partial += 1
            findings_fixed += _dup_sum(fixed_ids_here)
            # A finding with its own failed verdict is checked and still open;
            # any other uncredited finding was not verified either way.
            judged_open = {
                int(v["judged_issue_id"])
                for v in rescans
                if not v.get("passed") and v.get("instance_scoped") and v.get("judged_issue_id")
            }
            open_here = [i for i in unaddressed_ids_here if i in judged_open]
            unverified_here = [i for i in unaddressed_ids_here if i not in judged_open]
            findings_still_open += _dup_sum(open_here)
            findings_unaddressed += _dup_sum(unverified_here)
            if len(covered_ids_list) > 1:
                all_still_open_ids.extend(open_here)
                all_unaddressed_ids.extend(unverified_here)
        elif status == "no_fix_needed":
            # Nothing was edited by this package and the scanner no longer
            # reports the finding. Resolved by an earlier package's change
            # in this run, or already clean before the run.
            no_fix_needed_count += 1
            if resolved_by:
                findings_resolved_by_other += pkg_findings
            else:
                findings_no_fix_needed += pkg_findings
        elif status == "rolled_back":
            rolled_back += 1
            findings_remain += pkg_findings
            # Queue for retry ONLY if the original package was a real batch
            # (>1 covered finding). Retry was designed to break batched
            # packages into per-finding singletons — each might now hit its
            # own KB entry. With batching disabled globally, every package
            # is already a singleton, so retry becomes "re-run the exact
            # same SA-3 + SA-4 path at temperature 0.2 hoping for a lucky
            # different plan." That's not reliable engineering — it just
            # burns env2 minutes. Skip and accept the rolled_back verdict.
            #
            # (If per-file batching is ever re-enabled with per-finding
            # verify, this guard automatically re-engages the retry loop.)
            if len(covered_ids_list) > 1:
                all_rolled_back_ids.extend(covered_ids_list)
            elif _plan_went_stale(sresults) and _resolved_by_earlier_package(pkg, changed_by_pkg):
                # Not luck: the plan was made against the file before an
                # earlier package of this run changed it, so its edit no
                # longer matched. One fresh plan against the current file,
                # judged as usual.
                emit_trace_demo(
                    run_id,
                    "master",
                    "MESSAGE",
                    f"🔁 Package #{pkg['id']}: its edit no longer matched the file (changed by an "
                    "earlier package in this run) — re-planning this finding once against the "
                    "current file",
                )
                all_rolled_back_ids.extend(covered_ids_list)
        else:
            failed += 1
            findings_remain += pkg_findings

    # -----------------------------------------------------------------------
    # Retry phase — resubmit each unaddressed finding as a singleton package.
    # Batch mode is fast but the LLM may only emit edits for a subset of the
    # batched findings; the un-emitted ones show as "unaddressed" above.
    # Retry gives each its own attempt: KB replay fires per-finding, so any
    # check_id with a proven KB recipe should land. Findings that still don't
    # fix after retry are truly unaddressed by the current KB + LLM state.
    #
    # Universal — same singleton pipeline used in the normal remediation
    # flow, no scanner-specific / rule-specific logic. Works for any batched
    # finding that missed the batch fix.
    # -----------------------------------------------------------------------
    retry_attempted = 0
    retry_fixed = 0
    retry_resolved = 0  # gone before the retry edited anything (earlier change in this run)
    retry_failed = 0
    # Cycle-prevention: never retry the same issue_id twice. Rolled_back
    # findings sometimes end up in both lists (edge cases in partial_success
    # or planner races); the set makes second-pass a no-op.
    already_retried: set[int] = set()

    # A retry package gets the same review settings as the package it replaces,
    # so a re-planned fix in a review run is still reviewed before it counts.
    review_by_issue: dict[int, tuple[bool, bool]] = {}
    for _pkg in pkg_rows:
        if _pkg.get("issue_id") is not None:
            review_by_issue[int(_pkg["issue_id"])] = (bool(_pkg.get("review_required")), False)
    try:
        _git_rows = (
            sb.table("remediation_packages")
            .select("issue_id, git_native_review")
            .eq("agent_run_id", run_id)
            .execute()
            .data
            or []
        )
        for _r in _git_rows:
            if _r.get("issue_id") is not None and int(_r["issue_id"]) in review_by_issue:
                _rev, _ = review_by_issue[int(_r["issue_id"])]
                review_by_issue[int(_r["issue_id"])] = (_rev, bool(_r.get("git_native_review")))
    except Exception:  # noqa: BLE001, S110 — column absent before migration 0042
        pass

    if all_unaddressed_ids or all_rolled_back_ids or all_still_open_ids:
        emit_trace_demo(
            run_id,
            "master",
            "MESSAGE",
            f"🔁 Retry phase: {len(all_unaddressed_ids)} unaddressed + "
            f"{len(all_rolled_back_ids)} rolled-back finding(s) — "
            f"resubmitting each as a singleton for its own fresh SA-3 + fix attempt",
        )

        # Lazy imports (same pattern as planner_demo) — keeps module light.
        from .remediation.classifier import classify_finding  # noqa: PLC0415
        from .remediation.planner_demo import (  # noqa: PLC0415
            _lookup_demo_asset,
            _persist_to_demo,
            _plan_and_enrich,
        )
        from .remediation.prompt_router import load_sa3_prompt  # noqa: PLC0415

        sb_pub = supabase_admin()

        try:
            prompt_row = load_sa3_prompt(sb_pub, source=None, family=None, default_version="v1.4")
        except Exception as e:  # noqa: BLE001
            emit_trace_demo(
                run_id,
                "master",
                "ERROR",
                f"Retry phase aborted — could not load SA-3 prompt: {type(e).__name__}: {str(e)[:200]}",
            )
            prompt_row = None

        if prompt_row is not None:
            # Load all patterns + demo assets once, reused across retries
            pattern_rows = sb_pub.table("remediation_patterns").select("*").execute().data or []
            patterns_by_family = {r["family"]: r for r in pattern_rows}
            all_assets = sb.table("assets").select("*").execute().data or []

            # Bulk-load ALL retry-candidate issues (both buckets) + raw findings
            # in ONE query — cheap even at scale, ensures issue_by_id has
            # every id we might touch.
            combined_ids = list(
                dict.fromkeys(all_unaddressed_ids + all_rolled_back_ids + all_still_open_ids)
            )
            issue_rows = sb.table("issues").select("*").in_("id", combined_ids).execute().data or []
            issue_by_id = {int(r["id"]): r for r in issue_rows}

            raw_ids = [
                r.get("raw_finding_id") for r in issue_rows if r.get("raw_finding_id") is not None
            ]
            raw_by_id: dict[int, dict] = {}
            if raw_ids:
                raw_rows = (
                    sb_pub.table("raw_findings").select("id, raw").in_("id", raw_ids).execute().data
                    or []
                )
                raw_by_id = {r["id"]: (r.get("raw") or {}) for r in raw_rows}

            # ---- Helper: retry ONE issue as a singleton package ----
            # Returns one of "success" / "failed" / "skipped" so the caller
            # can update the right bucket counters. No side-effects on the
            # findings_* aggregates — those live in the caller for clarity.
            def _retry_one(issue_id: int, source_bucket: str, idx: int, total: int) -> str:
                nonlocal retry_attempted, retry_fixed, retry_failed, retry_resolved
                issue = issue_by_id.get(issue_id)
                if not issue:
                    return "skipped"

                raw = raw_by_id.get(issue.get("raw_finding_id"))
                family = classify_finding(issue, raw=raw)
                if family == "unknown":
                    return "skipped"

                pattern = patterns_by_family.get(family)
                if not pattern:
                    return "skipped"

                asset = _lookup_demo_asset(all_assets, issue)

                emit_trace_demo(
                    run_id,
                    "master",
                    "MESSAGE",
                    f"🔁 Retry [{idx}/{total}] issue {issue_id} "
                    f"(family={family}, from={source_bucket}) — generating singleton package",
                )

                try:
                    pkg = _plan_and_enrich(
                        run_id, prompt_row, issue, pattern, asset, family, sb_pub, raw
                    )
                    _review, _git_review = review_by_issue.get(int(issue_id), (False, False))
                    new_pkg_id = _persist_to_demo(
                        sb,
                        pkg,
                        run_id,
                        review_required=_review or _git_review,
                        git_native_review=_git_review,
                    )
                except Exception as e:  # noqa: BLE001
                    emit_trace_demo(
                        run_id,
                        "master",
                        "ERROR",
                        f"Retry planner failed for issue {issue_id}: "
                        f"{type(e).__name__}: {str(e)[:200]}",
                    )
                    retry_failed += 1
                    retry_attempted += 1
                    return "failed"

                if not new_pkg_id:
                    emit_trace_demo(
                        run_id,
                        "master",
                        "ERROR",
                        f"Retry planner returned no package id for issue {issue_id}",
                    )
                    retry_failed += 1
                    retry_attempted += 1
                    return "failed"

                _set_package_status(sb, new_pkg_id, "ready_for_execution")
                try:
                    new_fix_run_id = run_fixer(
                        new_pkg_id,
                        agent_run_id=run_id,
                        sb=sb,
                        emit_fn=emit_trace_demo,
                        environment="sandbox",
                    )
                except Exception as e:  # noqa: BLE001
                    emit_trace_demo(
                        run_id,
                        "master",
                        "ERROR",
                        f"Retry fixer dispatch failed for issue {issue_id}: "
                        f"{type(e).__name__}: {str(e)[:200]}",
                    )
                    _set_package_status(sb, new_pkg_id, "fix_failed")
                    retry_failed += 1
                    retry_attempted += 1
                    return "failed"

                # Read singleton package outcome
                row = (
                    sb.table("fix_runs")
                    .select("id, status, validation_results, step_results")
                    .eq("id", new_fix_run_id)
                    .limit(1)
                    .execute()
                    .data
                    or []
                )
                row_data = row[0] if row else {}
                retry_status = row_data.get("status", "unknown")
                # Same sync the main loop does, so the Remediation page shows
                # the retry package's real outcome, not "awaiting approval".
                _retry_pkg_status = _FIX_RUN_TO_PACKAGE_STATUS.get(retry_status)
                if _retry_pkg_status == "fixed" and _review:
                    _retry_pkg_status = "awaiting_review"  # same override as the main loop
                _set_package_status(sb, new_pkg_id, _retry_pkg_status)
                retry_vresults = row_data.get("validation_results") or []
                retry_rescans = [v for v in retry_vresults if v.get("is_rescan")]
                retry_passed = [v for v in retry_rescans if v.get("passed")]

                fix_runs.append(
                    {
                        "package_id": new_pkg_id,
                        "fix_run_id": new_fix_run_id,
                        "status": retry_status,
                        "phase": f"retry_{source_bucket}",
                        "issue_id": issue_id,
                    }
                )

                retry_attempted += 1
                if _is_no_change_run(
                    retry_status, row_data.get("step_results") or [], retry_vresults
                ):
                    # Gone before the retry edited anything: an earlier change in
                    # this run resolved it. Not a fix by the retry.
                    retry_resolved += 1
                    return "resolved"
                post_fix_passed = [v for v in retry_passed if v.get("phase") != "baseline"]
                if retry_status == "success" and post_fix_passed:
                    retry_fixed += 1
                    return "success"
                if retry_status in ("rolled_back", "failed"):
                    retry_failed += 1
                    return "failed"
                # Unknown / edge — treat as skipped for accounting
                return "skipped"

            # ---- Pass 1: retry unaddressed findings (from success/partial batches) ----
            # A success at the batch level means the file wasn't rolled back;
            # unaddressed findings on it are the ones whose check_id wasn't
            # covered by a passing rescan. Retry decrements findings_unaddressed
            # and moves to findings_fixed or findings_remain based on outcome.
            unique_unaddressed = list(dict.fromkeys(all_unaddressed_ids))
            _combined_total = len(
                set(unique_unaddressed) | set(all_rolled_back_ids) | set(all_still_open_ids)
            )
            for _retry_idx, issue_id in enumerate(unique_unaddressed, start=1):
                if is_cancellation_requested_demo(run_id):
                    raise RunCancelledError("Demo run cancelled during retry stage")
                if issue_id in already_retried:
                    continue
                already_retried.add(issue_id)

                outcome = _retry_one(issue_id, "unaddressed", _retry_idx, _combined_total)
                if outcome == "resolved":
                    findings_unaddressed -= _dup(issue_id)
                    findings_resolved_by_other += _dup(issue_id)
                elif outcome == "success":
                    findings_unaddressed -= _dup(issue_id)
                    findings_fixed += _dup(issue_id)
                elif outcome == "failed":
                    findings_unaddressed -= _dup(issue_id)
                    findings_remain += _dup(issue_id)
                # skipped: no counter change (finding stays as-is)

            # ---- Pass 2: retry rolled-back findings ----
            # Rolled-back = batch or singleton package that halted mid-fix and
            # restored the file. File is now pristine — a fresh SA-3 attempt
            # may land, especially if THIS run captured a KB entry earlier.
            unique_rolled_back = list(dict.fromkeys(all_rolled_back_ids))
            _rb_idx = len(unique_unaddressed)
            for issue_id in unique_rolled_back:
                if is_cancellation_requested_demo(run_id):
                    raise RunCancelledError("Demo run cancelled during retry stage")
                if issue_id in already_retried:
                    continue
                already_retried.add(issue_id)
                _rb_idx += 1

                outcome = _retry_one(issue_id, "rolled_back", _rb_idx, _combined_total)
                if outcome == "resolved":
                    findings_remain -= _dup(issue_id)
                    findings_resolved_by_other += _dup(issue_id)
                elif outcome == "success":
                    findings_remain -= _dup(issue_id)
                    findings_fixed += _dup(issue_id)
                # failed / skipped: leave counters as-is (finding stays in remain)

            # ---- Pass 3: retry findings left open by a partly fixed package ----
            # The verified fixes stay in the file; each open finding gets its
            # own package, planned against the file as it is now.
            for issue_id in dict.fromkeys(all_still_open_ids):
                if is_cancellation_requested_demo(run_id):
                    raise RunCancelledError("Demo run cancelled during retry stage")
                if issue_id in already_retried:
                    continue
                already_retried.add(issue_id)
                _rb_idx += 1
                outcome = _retry_one(issue_id, "still_open", _rb_idx, _combined_total)
                if outcome == "resolved":
                    findings_still_open -= _dup(issue_id)
                    findings_resolved_by_other += _dup(issue_id)
                elif outcome == "success":
                    findings_still_open -= _dup(issue_id)
                    findings_fixed += _dup(issue_id)

        emit_trace_demo(
            run_id,
            "master",
            "MESSAGE",
            f"🔁 Retry phase complete: {retry_attempted} attempted · "
            f"{retry_fixed} fixed on retry · {retry_resolved} already resolved by earlier "
            f"changes · {retry_failed} still failed/rolled_back",
        )

    result = {
        "skipped": False,
        "total": len(pkg_rows),
        "succeeded": succeeded,
        "partial": partial,
        "no_fix_needed": no_fix_needed_count,
        "failed": failed,
        "rolled_back": rolled_back,
        "findings_covered": findings_covered,
        "findings_fixed": findings_fixed,
        "findings_remain": findings_remain,
        "findings_no_fix_needed": findings_no_fix_needed,
        "findings_resolved_by_other": findings_resolved_by_other,
        "findings_still_open": findings_still_open,
        "findings_unaddressed": findings_unaddressed,
        "retry_attempted": retry_attempted,
        "retry_fixed": retry_fixed,
        "retry_resolved": retry_resolved,
        "retry_failed": retry_failed,
        "fix_runs": fix_runs,
    }
    # Trace summary — omit optional buckets when zero to keep it tight
    _res_suffix = (
        f", {findings_resolved_by_other} resolved by another package's fix"
        if findings_resolved_by_other
        else ""
    )
    _nfn_suffix = (
        f", {findings_no_fix_needed} already clean before this run"
        if findings_no_fix_needed
        else ""
    )
    _un_suffix = f", {findings_unaddressed} unaddressed" if findings_unaddressed else ""
    _open_suffix = (
        f", {findings_still_open} still open (rest of their package fixed)"
        if findings_still_open
        else ""
    )
    _retry_suffix = (
        f" (retry: {retry_fixed}/{retry_attempted} fixed"
        + (f", {retry_resolved} already resolved by earlier changes" if retry_resolved else "")
        + ")"
        if retry_attempted
        else ""
    )
    emit_trace_demo(
        run_id,
        "master",
        "MESSAGE",
        f"Received FIX_DONE — {findings_fixed} fixed, {findings_remain} rolled back"
        f"{_res_suffix}{_open_suffix}{_nfn_suffix}{_un_suffix} (across {len(pkg_rows)} package(s))"
        f"{_retry_suffix}",
    )
    return {"fix_result": result}


def _summarize_node(state: DemoMasterState) -> dict:
    """Finalize the demo run — update agent_runs, emit DONE."""
    run_id = state["run_id"]
    sb = supabase_admin_demo()

    sample = state.get("sample_result", {})
    remediation = state.get("remediation_result", {})
    fix = state.get("fix_result", {})

    sampled = sample.get("sampled", 0)

    sb.table("agent_runs").update(
        {
            "status": "completed",
            "completed_at": datetime.now(UTC).isoformat(),
        }
    ).eq("run_id", run_id).execute()

    if fix.get("skipped"):
        fix_summary = "fix stage skipped"
    else:
        # Finding-level report. "Fixed" counts only findings SA-4's re-scan
        # proved gone after a change made in this run: fixed by their own
        # package, or by an earlier package that changed the same file.
        # Findings already clean before the run, and findings a successful
        # package did not verify (unaddressed), are reported separately.
        f_fixed = fix.get("findings_fixed", 0)
        f_remain = fix.get("findings_remain", 0)
        f_nfn = fix.get("findings_no_fix_needed", 0)
        f_res = fix.get("findings_resolved_by_other", 0)
        f_un = fix.get("findings_unaddressed", 0)
        f_open = fix.get("findings_still_open", 0)
        fix_summary = f"{f_fixed + f_res} fixed · {f_remain} rolled back"
        if f_open:
            fix_summary += f" · {f_open} still open"
        if f_nfn:
            fix_summary += f" · {f_nfn} already clean"
        if f_un:
            fix_summary += f" · {f_un} not verified"

    emit_trace_demo(
        run_id,
        "master",
        "DONE",
        f"DEMO_COMPLETE — {sampled} sampled · "
        f"{remediation.get('persisted', 0)} remediation package(s) generated · {fix_summary}",
        payload={
            "from": "master",
            "status": "DEMO_COMPLETE",
            "scan_id": run_id,
            "records_sampled": sampled,
            "families_found": sample.get("families_found", []),
            "families_missing": sample.get("families_missing", []),
            "records_enriched": sampled,  # Already enriched from real pipeline
            "records_remediated": remediation.get("persisted", 0),
            "epss_hits": 0,
            "kev_hits": 0,
            "nvd_hits": 0,
            "fix_result": fix,
        },
    )
    return {}


def _fail_node(state: DemoMasterState) -> dict:
    """Mark demo run as failed. Stashes the error under summary.error since
    agent_runs has no dedicated error column (migration 0001 shape)."""
    run_id = state["run_id"]
    msg = state.get("error_message") or "Unknown error"
    sb = supabase_admin_demo()
    sb.table("agent_runs").update(
        {
            "status": "failed",
            "completed_at": datetime.now(UTC).isoformat(),
            "summary": {"error": msg[:1000], "from": "master_demo"},
        }
    ).eq("run_id", run_id).execute()
    emit_trace_demo(run_id, "master", "ERROR", f"Demo run failed: {msg[:300]}")
    return {}


# ============================================================================
# Graph
# ============================================================================


def _build_graph():
    graph = StateGraph(DemoMasterState)
    graph.add_node("load_context", _load_context_node)
    graph.add_node("sample", _sample_node)
    graph.add_node("enrich", _enrich_node)
    graph.add_node("remediate", _remediate_node)
    graph.add_node("fix", _fix_node)
    graph.add_node("summarize", _summarize_node)
    graph.add_node("fail", _fail_node)

    graph.add_edge(START, "load_context")
    graph.add_edge("load_context", "sample")
    graph.add_edge("sample", "remediate")
    graph.add_edge("remediate", "fix")
    graph.add_edge("fix", "summarize")
    graph.add_edge("summarize", END)
    graph.add_edge("fail", END)

    return graph.compile()


_GRAPH = _build_graph()


def run_demo_master(
    run_id: str,
    real_run_id: str | None = None,
    hitl: bool = False,
    per_scanner_cap: int | None = None,
    *,
    hitl_review: bool = False,
    hitl_git_review: bool = False,
) -> None:
    """Compile-once graph, invoke per run. Falls back to _fail_node on exception.

    Args:
        run_id: the demo agent_run_id.
        real_run_id: optional — the linked real fetch's run_id whose -ec2 output
            we should sample from. When called from /agents/trigger_demo this
            is always set (chained flow); when called standalone it's None
            (samples across all -ec2 issues).
        hitl: human-in-the-loop mode. When True, pipeline pauses after SA-3
            persists packages (SA-4 does not auto-run). Packages are marked
            awaiting_approval; per-package approval in the Remediation page
            triggers the fixer.
        per_scanner_cap: override for _SOURCE_SCOOPS. HITL default is 5
            (kept reviewable). None keeps the standard auto-demo cap.
    """
    try:
        _GRAPH.invoke(
            {
                "run_id": run_id,
                "real_run_id": real_run_id,
                "hitl": hitl,
                "hitl_review": hitl_review,
                "hitl_git_review": hitl_git_review,
                "per_scanner_cap": per_scanner_cap,
            }
        )
    except RunCancelledError:
        # Cancellation was already recorded by the sub-agent that detected it —
        # don't call _fail_node (which would overwrite the cancelled status).
        pass
    except Exception as e:  # noqa: BLE001
        _fail_node({"run_id": run_id, "error_message": f"{type(e).__name__}: {str(e)[:300]}"})
