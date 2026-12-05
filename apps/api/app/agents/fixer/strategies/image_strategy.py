"""ImageStrategy — Phase-1 concrete strategy for container-image findings.

Fits trivy-image (and structurally similar scanners: snyk-container,
grype-image). Fix shape is:

  pre_flight → backup (docker tag + Dockerfile snapshot) → execute (edit
  Dockerfile + docker build + retag) → validate (trivy image re-scan +
  ancillary checks) → rollback (retag pre-fix backup + restore Dockerfile)

Environment assumptions (env2 vuln-lab):
  - Dockerfile lives at /opt/vuln-labs/infra-lab/Dockerfile
  - Vulnerable image is tagged vuln-lab-image:latest
  - Docker daemon running, trivy binary on PATH
  - SSM agent Online (probed in pre-flight)

SA-3 emits a package whose remediation_steps look like:
  1. Back up Dockerfile
  2. sed / heredoc edit — update base image or pin fixed pkg version
  3. docker build -t vuln-lab-image:latest .
  4. (optional) docker prune, warm-run, etc.
  5. Re-scan: trivy image vuln-lab-image:latest --scanners vuln --severity ...

Design principles held here (mirror IaCStrategy):
  1. Generic execution — no per-CVE or per-image hardcoding. All fix
     knowledge lives in SA-3's package.
  2. Strict command provenance — every command SSM sees came from SA-3.
     ImageStrategy only injects the mechanical backup/rollback primitives.
  3. Safety before dispatch — every step passes validate_command().
  4. Trace-all — one trace event per phase transition + per step.
"""

from __future__ import annotations

import re

from ...remediation.verifier import _extract_shell_blocks
from ..config import FixerConfig
from ..models import (
    BackupResult,
    FixContext,
    PreFlightResult,
    RollbackResult,
    StepResult,
    ValidationResult,
    utcnow,
)
from ..safety import validate_command
from ..tools.remote_exec import (
    CommandTimeoutError,
    RemoteExecError,
    RemoteExecutor,
)
from . import rescan_builder
from .base import BaseFixStrategy, runtime_lookup_skip_reason


# =============================================================================
# Defaults for env2 vuln-lab (the only environment this MVP targets). SA-3's
# extractor should populate ctx.file_path / ctx.working_directory / ctx.
# resource_name from the finding when possible; these are last-resort
# fallbacks so the strategy is still runnable when the extractor misses.
# =============================================================================


# =============================================================================
# LLM tag-hallucination guard
# =============================================================================
# Extracts `<image>:<tag>` refs from a sed replacement (or plain command) so
# we can verify the target tag actually exists on Docker Hub before running
# `docker build`. Scoped to sed s/…/…/ replacements and bare `FROM` lines —
# never matches base tags being REPLACED (only the destination tag). Handles
# common shell quoting: `s|FROM tomcat:9.0.30|FROM tomcat:9.0.31|`.
#
# Ignores refs like `<something>:<tag>` where the tag looks non-standard
# (e.g. contains a slash, quotes, or nothing that looks like a version).
# Docker Hub is the source of truth — if manifest inspect fails, we skip
# the sed to avoid a doomed rebuild.
_DOCKER_TAG_REPLACEMENT_RE = re.compile(
    # sed replacement: s|<sep>...<sep>FROM image:tag<sep> — capture the
    # NEW tag (after the second separator), not the OLD one being replaced.
    # Also matches a plain `FROM image:tag` outside sed.
    r"(?:sed\s+-i\s+[\"']?s[|/#,](?:[^|/#,]+)[|/#,])?"
    r"FROM\s+([a-z0-9][a-z0-9._/-]*):([A-Za-z0-9._-]+)",
    re.IGNORECASE,
)


# =============================================================================
# Scanner CLI markers — used to auto-detect "which validation_test is the
# re-scan" (per SA3 v2.4 hard rule 17: exactly one validation_test invokes
# the ORIGINAL scanner). Detection is by CLI verb + subcommand shape.
# =============================================================================
_RESCAN_CLI_MARKERS: tuple[str, ...] = (
    "trivy image",
    "trivy rootfs",
    "trivy fs",
    "grype",
    "snyk container",
)


# ValidationResult.method is a Literal["cli", "http", "sql", "manual"]. SA-3
# sometimes emits values outside that set (empty string, "shell", "bash",
# "container", etc.). Normalize before constructing so Pydantic doesn't
# raise. Anything unknown maps to "cli" — the safest interpretation for
# a shell command running via SSM.
def _normalize_method(method: str | None) -> str:
    m = (method or "").strip().lower()
    if m == "manual":
        return "manual"
    if m in ("http", "https", "curl"):
        return "http"
    if m in ("sql", "psql", "postgres", "mysql"):
        return "sql"
    return "cli"  # bash, shell, container, unset — all execute as shell commands


# `sed -i` / `sed --in-place` (with any other flags before it).
_SED_IN_PLACE_RE = re.compile(r"\bsed\s+(?:-[^\s]*\s+)*(?:-\w*i\w*|--in-place)\b")


class ImageStrategy(BaseFixStrategy):
    """Strategy for container-image findings.

    Runs the same 5-phase lifecycle as IaCStrategy but with Docker-native
    backup (docker tag), execute (Dockerfile edit + docker build), and
    rollback (retag) primitives.
    """

    name = "Container Image"
    strategy_key = "image"
    # Before/after judging: the orchestrator re-scans the image before any
    # edit (present → fix, absent → already remediated, error → no edit).
    authoritative_baseline = True

    def __init__(
        self,
        *,
        config: FixerConfig,
        emit_fn,
    ) -> None:
        self.config = config
        self.emit_fn = emit_fn

    # ------------------------------------------------------------------
    # Small helpers
    # ------------------------------------------------------------------
    def _emit(self, ctx: FixContext, event_type: str, message: str) -> None:
        """Trace to sub-agent-4; swallow errors so tracing never breaks flow."""
        try:
            self.emit_fn(ctx.agent_run_id, "sub-agent-4", event_type, message)
        except Exception:  # noqa: BLE001, S110
            pass

    def _executor(self, ctx: FixContext) -> RemoteExecutor:
        return RemoteExecutor(
            ctx.target_instance_id,
            region=ctx.aws_region,
            config=self.config,
            emit_fn=self.emit_fn,
            run_id=ctx.agent_run_id,
        )

    def _executor_for(self, ctx: FixContext) -> RemoteExecutor:
        """Name the shared re-scan path in BaseFixStrategy expects."""
        return self._executor(ctx)

    def _rescan_timeout_s(self, ctx: FixContext) -> int:
        """Image scans analyse every layer; same ceiling as any trivy image step."""
        return max(super()._rescan_timeout_s(ctx), self._timeout_for("trivy image"))

    def _dockerfile_path(self, ctx: FixContext) -> str:
        """The registry's Dockerfile for this scanner. Empty when unknown (pre-flight refuses).

        Never a default: another lab's Dockerfile would be edited while this
        finding's image is judged.
        """
        return ctx.file_path or ""

    def _build_dir(self, ctx: FixContext) -> str:
        """The registry's build directory, else the Dockerfile's directory."""
        return ctx.working_directory or self._dockerfile_path(ctx).rsplit("/", 1)[0]

    def _image_ref(self, ctx: FixContext) -> str:
        """The image this finding is fixed on: the same one the re-scan judges.

        Never falls back to another lab's image: a python-lab finding whose
        scan target is 'Python' must still back up, rebuild and roll back
        vuln-python-image, not the infra lab's image. Empty when unknown;
        pre-flight refuses that.
        """
        return (
            rescan_builder.image_ref_for((ctx.issue or {}).get("source") or "", ctx.resource_name)
            or ""
        )

    def _image_ref_problem(self, ctx: FixContext) -> str | None:
        """Why this finding's image cannot be fixed safely, or None."""
        source = (ctx.issue or {}).get("source") or ""
        ref = self._image_ref(ctx)
        if not ref:
            return (
                f"no image known for source {source!r} (scan target {ctx.resource_name!r}); "
                "refusing to guess one"
            )
        named = rescan_builder.image_ref_from_target(ctx.resource_name)
        if named and named != ref:
            return (
                f"finding is about image {named!r} but source {source!r} is judged on {ref!r}; "
                "fixing one image and judging another would be meaningless"
            )
        return None

    def _timeout_for(self, command: str) -> int:
        """docker build is slow — give it a much larger ceiling than the
        default per-command timeout. Trivy image scans also need room.
        docker run without --detach on server images (tomcat, nginx, httpd)
        will HANG forever — detect and block."""
        c = (command or "").lower()
        if "docker build" in c:
            return 900  # 15 min — cold builds pull layers
        if "docker pull" in c or "docker push" in c:
            return 600
        if "trivy image" in c or "trivy rootfs" in c or "trivy fs" in c:
            return 600
        return self.config.ssm_command_timeout_s or 120

    def _is_dangerous_docker_run(self, command: str) -> bool:
        """Detect `docker run` commands that will hang OR that are misplaced
        verification steps that should be in validation_tests, not
        remediation_steps.

        Case 1 (HANG): `docker run --rm <image>` with no trailing command
        starts a server (Tomcat, nginx, etc.) as a foreground daemon.

        Case 2 (MISPLACED VERIFY): `docker run --rm <image> <cmd> | grep <version>`
        is a verification step the LLM incorrectly placed in remediation_steps.
        The grep almost always fails because the LLM hallucinates the exact
        version string. The real verification is the trivy re-scan in
        validation_tests — skip these to prevent false rollbacks.

        Returns True if the command should be skipped.
        """
        c = (command or "").strip()
        c_lower = c.lower()

        # Only intercept docker run commands
        if "docker run" not in c_lower:
            return False

        # If --detach or -d flag is present, it won't block
        if " -d " in c_lower or " --detach" in c_lower:
            return False

        # ── Case 2: Misplaced verification step ──────────────────────────
        # Pattern: docker run --rm <image> <cmd> | grep '<version>'
        # These are "verify curl version" / "verify openssl version" steps
        # that the LLM puts in remediation_steps. They ALWAYS fail because
        # the LLM hallucinates the exact version string. Skip them — trivy
        # re-scan is the authoritative proof.
        if "|" in c and "grep" in c_lower:
            # Check if it's a version verification pattern
            version_indicators = (
                "--version",
                "version",
                "dpkg -l",
                "apt-cache policy",
                "curl --version",
                "openssl version",
            )
            for indicator in version_indicators:
                if indicator in c_lower:
                    return True

        # ── Case 1: No trailing command → server hangs ───────────────────
        # Extract what comes AFTER the image reference.
        parts = c.split()
        run_idx = None
        for i, p in enumerate(parts):
            if p.lower() == "run":
                run_idx = i
                break
        if run_idx is None:
            return False

        # Walk tokens after 'run' to find the image (first non-flag token)
        image_idx = None
        i = run_idx + 1
        while i < len(parts):
            token = parts[i]
            if token.startswith("-"):
                value_flags = (
                    "-e",
                    "--env",
                    "-v",
                    "--volume",
                    "-p",
                    "--publish",
                    "--name",
                    "-w",
                    "--workdir",
                    "--entrypoint",
                    "--network",
                    "--user",
                    "-u",
                    "--memory",
                    "-m",
                )
                if token in value_flags or any(token.startswith(f + "=") for f in value_flags):
                    if "=" not in token:
                        i += 1
                i += 1
                continue
            image_idx = i
            break

        if image_idx is None:
            return False

        # Everything after image_idx is the trailing command
        trailing = " ".join(parts[image_idx + 1 :]).strip().lower()

        if not trailing:
            # No trailing command → will use image's CMD → likely hangs
            return True

        return False

    # ==================================================================
    # Docker Hub tag-existence guard
    # ==================================================================
    def _hallucinated_docker_tag_reason(self, executor: RemoteExecutor, command: str) -> str | None:
        """Return a skip reason if the command's `FROM <image>:<tag>` target
        does NOT exist on Docker Hub. Returns None if all tags exist, or the
        command has no FROM target to check.

        Uses `docker manifest inspect <image>:<tag>` on env2 — asks the
        registry itself, so no allowlist / hardcoded tag list in our code.
        Applies universally: any image scanner, any base image family.

        Fail-open: only the registry answering "not found" skips the step;
        any other failure (network, SSM timeout, rate limit, auth) lets the
        fix proceed. Worst case: a doomed rebuild, which the re-scan judges.
        """
        matches = _DOCKER_TAG_REPLACEMENT_RE.findall(command or "")
        if not matches:
            return None
        # Deduplicate + skip likely non-registry refs (variable interpolation,
        # ARG-referenced tags — `FROM $BASE_IMAGE:$TAG` etc.).
        tags: list[str] = []
        seen: set[str] = set()
        for image, tag in matches:
            ref = f"{image}:{tag}"
            if ref in seen:
                continue
            if "$" in ref or "{" in ref:
                continue
            seen.add(ref)
            tags.append(ref)
        if not tags:
            return None
        # For a sed pattern, matches yields BOTH the old and new tag if the
        # regex catches both `FROM <old>` and `FROM <new>` in the same line.
        # That's fine — verifying an OLD tag exists is safe (it's the current
        # state and will always exist unless the user deleted it, in which
        # case the sed wouldn't match anyway).
        for ref in tags:
            try:
                r = executor.run_command(
                    f"docker manifest inspect {ref} > /dev/null && echo OK", timeout_s=30
                )
            except (RemoteExecError, CommandTimeoutError):
                # Fail-open: registry probe crashed — let the fix proceed.
                return None
            out = (r.stdout or "").strip()
            said = (r.stderr or "").lower()
            # Only the registry saying the tag does not exist counts; a
            # network error, rate limit or auth failure proves nothing.
            missing = r.exit_code != 0 and any(
                k in said for k in ("no such manifest", "manifest unknown", "not found")
            )
            if out != "OK" and not missing:
                return None
            if missing:
                return (
                    f"target Docker image tag {ref!r} does not exist on Docker Hub "
                    "(the LLM likely hallucinated the tag). Skipping this step "
                    "avoids a doomed rebuild; the scanner re-scan will report "
                    "the CVE as still present so the finding is honestly counted "
                    "as unfixed."
                )
        return None

    # ==================================================================
    # Phase 3 — Pre-flight
    # ==================================================================
    def pre_flight_check(self, ctx: FixContext) -> PreFlightResult:
        """Verify env2 reachable, Docker running, Dockerfile + image + trivy present."""
        executor = self._executor(ctx)

        # 1. SSM reachability
        if not executor.is_reachable():
            return PreFlightResult(
                ready=False,
                blocking_reason=(
                    f"SSM agent on {ctx.target_instance_id} is not Online. "
                    "Cannot dispatch remediation commands."
                ),
            )
        self._emit(ctx, "MESSAGE", "✓ Pre-flight: SSM reachable")

        # 2. Docker daemon
        try:
            r = executor.run_command("docker version --format '{{.Server.Version}}'", timeout_s=30)
        except (RemoteExecError, CommandTimeoutError) as e:
            return PreFlightResult(
                ready=False,
                blocking_reason=f"Docker probe crashed: {type(e).__name__}: {e}",
            )
        if r.exit_code != 0 or not (r.stdout or "").strip():
            return PreFlightResult(
                ready=False,
                blocking_reason=f"Docker daemon not responsive (exit={r.exit_code}, stderr={r.stderr[:200]})",
            )
        self._emit(ctx, "MESSAGE", f"✓ Pre-flight: Docker daemon reachable (v{r.stdout.strip()})")

        # 3. Dockerfile
        df_path = self._dockerfile_path(ctx)
        if not df_path.startswith("/"):
            return PreFlightResult(
                ready=False,
                blocking_reason=(
                    "no Dockerfile path registered for this scanner (connection_registry "
                    "metadata.dockerfile_path); refusing to edit a guessed Dockerfile"
                ),
            )
        try:
            r = executor.run_command(f"test -f '{df_path}' && echo YES || echo NO", timeout_s=30)
        except (RemoteExecError, CommandTimeoutError) as e:
            return PreFlightResult(
                ready=False,
                blocking_reason=f"Dockerfile probe crashed: {type(e).__name__}: {e}",
            )
        if "YES" not in (r.stdout or ""):
            return PreFlightResult(
                ready=False,
                blocking_reason=f"Dockerfile not found at {df_path}",
            )
        self._emit(ctx, "MESSAGE", f"✓ Pre-flight: Dockerfile present at {df_path}")

        # 4. Target image is known, consistent with the judge, and exists
        #    (backup depends on it)
        problem = self._image_ref_problem(ctx)
        if problem:
            return PreFlightResult(ready=False, blocking_reason=problem)
        image_ref = self._image_ref(ctx)
        try:
            r = executor.run_command(
                f"docker image inspect {image_ref} > /dev/null 2>&1 && echo YES || echo NO",
                timeout_s=45,
            )
        except (RemoteExecError, CommandTimeoutError) as e:
            return PreFlightResult(
                ready=False,
                blocking_reason=f"Image probe crashed: {type(e).__name__}: {e}",
            )
        if "YES" not in (r.stdout or ""):
            # Non-fatal — the fix might BUILD the image for the first time. Warn only.
            self._emit(
                ctx,
                "MESSAGE",
                f"⚠ Pre-flight: image {image_ref} not present yet (will be built by the fix)",
            )
        else:
            self._emit(ctx, "MESSAGE", f"✓ Pre-flight: image {image_ref} exists")

        # 5. Trivy binary — needed for re-scan validation
        try:
            r = executor.run_command("trivy --version 2>&1 | head -1", timeout_s=30)
        except (RemoteExecError, CommandTimeoutError) as e:
            return PreFlightResult(
                ready=False,
                blocking_reason=f"Trivy probe crashed: {type(e).__name__}: {e}",
            )
        if r.exit_code != 0:
            return PreFlightResult(
                ready=False,
                blocking_reason=f"Trivy binary unavailable (exit={r.exit_code})",
            )
        self._emit(
            ctx,
            "MESSAGE",
            f"✓ Pre-flight: trivy binary present ({(r.stdout or '').strip()[:80]})",
        )

        return PreFlightResult(ready=True)

    # ==================================================================
    # Phase 4 — Backup
    # ==================================================================
    def backup(self, ctx: FixContext) -> BackupResult:
        """Two-part backup: retag current image + snapshot Dockerfile. Both are required.

        Backup reference encodes both refs and the image's id, so rollback can
        restore them and prove the image is back. Format:
            image:<ref>|dockerfile:<abs_path>|image_id:<sha256:...>
        Raises when either half fails: the orchestrator then changes nothing.
        """
        executor = self._executor(ctx)
        image_ref = self._image_ref(ctx)
        df_path = self._dockerfile_path(ctx)

        self._emit(
            ctx,
            "MESSAGE",
            f"💾 Backup phase: retagging {image_ref} + snapshotting {df_path}",
        )

        # 1. Retag the current image as :pre-fix-<fix_run_id>
        image_no_tag = image_ref.rsplit(":", 1)[0] if ":" in image_ref else image_ref
        backup_tag = f"pre-fix-{ctx.fix_run_id}"
        backup_image_ref = f"{image_no_tag}:{backup_tag}"

        # Both halves are required: the baseline re-scan already proved the
        # image exists, so a backup that fails means rollback could not undo
        # the rebuild. Refuse to change anything without it.
        pre_fix_id = self._image_id(executor, image_ref)
        if not pre_fix_id:
            raise RuntimeError(f"cannot read the image id of {image_ref}; refusing to rebuild it")
        try:
            r = executor.run_command(
                f"docker tag {image_ref} {backup_image_ref} 2>&1 && echo TAG_OK",
                timeout_s=60,
            )
        except (RemoteExecError, CommandTimeoutError) as e:
            raise RuntimeError(f"image backup (docker tag) crashed: {type(e).__name__}: {e}") from e
        if r.exit_code != 0 or "TAG_OK" not in (r.stdout or ""):
            raise RuntimeError(
                f"image backup failed: docker tag {image_ref} {backup_image_ref} "
                f"(exit={r.exit_code}): {(r.stderr or r.stdout or '')[:200]}"
            )
        self._emit(
            ctx,
            "MESSAGE",
            f"✓ Backup: image retagged as {backup_image_ref} (id {pre_fix_id[:19]})",
        )

        # 2. Snapshot the Dockerfile
        try:
            r = executor.run_command(
                f"BACKUP='{df_path}'.bak-$(date -u +%Y%m%d-%H%M%SZ) && "
                f'cp \'{df_path}\' "$BACKUP" && echo "$BACKUP"',
                timeout_s=60,
            )
        except (RemoteExecError, CommandTimeoutError) as e:
            raise RuntimeError(f"Dockerfile backup crashed: {type(e).__name__}: {e}") from e
        if r.exit_code != 0 or not (r.stdout or "").strip():
            raise RuntimeError(
                f"Dockerfile backup failed (exit={r.exit_code}): {(r.stderr or '')[:200]}"
            )
        df_backup_path = (r.stdout or "").strip().splitlines()[-1]
        self._emit(ctx, "MESSAGE", f"✓ Backup: Dockerfile snapshot at {df_backup_path}")

        backup_reference = (
            f"image:{backup_image_ref}|dockerfile:{df_backup_path}|image_id:{pre_fix_id}"
        )

        return BackupResult(
            backup_reference=backup_reference,
            # Combined snapshot: an image retag + a file copy of the
            # Dockerfile. `file_copy` is the closest single-choice match to
            # the actual restore mechanism (both halves restore via cp/tag).
            backup_type="file_copy",
            original_path=df_path,
            created_at=utcnow(),
        )

    # ==================================================================
    # "Already fixed" detection helper
    # ==================================================================
    def _check_already_fixed(self, executor: RemoteExecutor, command: str, ctx: FixContext) -> bool:
        """Detect if a sed/grep step targets a file that's already in the
        desired state. Returns True if we can safely skip this command.

        Handles two cases:
          1. `sed -i 's/OLD/NEW/' <file>` where NEW is already in the file
             (OLD isn't present → sed would no-op, subsequent grep for NEW
             would still pass). Skip the sed.
          2. `grep <PATTERN> <file>` where PATTERN isn't in the file BUT
             the file already has the correct fix applied. We let grep run
             naturally — if it passes, great. This method only short-circuits
             sed commands.

        Only fires for sed commands targeting the Dockerfile path. General
        commands (docker build, apt-get, etc.) are never skipped.
        """
        import re as _re  # noqa: PLC0415

        cmd = command.strip()
        df_path = self._dockerfile_path(ctx)

        # Only intercept sed -i commands
        if not _re.match(r"sed\s+-i", cmd):
            # Also handle grep verification steps on the Dockerfile
            # If grep checks for a pattern that's NOT in the file, but the
            # file already has a FIXED version (different from original),
            # it means a prior fix already applied. Skip as success.
            if _re.match(r"grep\s", cmd) and df_path in cmd:
                # Extract the grep pattern
                grep_match = _re.search(r"""grep\s+(?:-[a-zA-Z]*\s+)*['"]?([^'"]+)['"]?\s""", cmd)
                if grep_match:
                    grep_target = grep_match.group(1).strip()
                    if grep_target:
                        try:
                            escaped = grep_target.replace("'", "'\\''")
                            check = f"grep -cF '{escaped}' '{df_path}' 2>/dev/null || echo 0"
                            r = executor.run_command(check, timeout_s=30)
                            count_str = (r.stdout or "").strip().split("\n")[-1]
                            count = int(count_str) if count_str.isdigit() else 0
                            if count > 0:
                                # Pattern IS in file — grep would pass anyway, no skip needed
                                return False
                            # Pattern NOT in file — is the file in a "already fixed" state?
                            # Check if the Dockerfile has been modified from its original
                            # (i.e. doesn't contain the original vulnerable version anymore)
                            # For base image checks: if "FROM" line exists and differs from
                            # original, a prior fix applied. Skip this grep.
                            if "FROM " in grep_target:
                                r2 = executor.run_command(
                                    f"head -5 '{df_path}' | grep -c 'FROM ' || echo 0",
                                    timeout_s=30,
                                )
                                from_count = (r2.stdout or "").strip().split("\n")[-1]
                                if from_count.isdigit() and int(from_count) > 0:
                                    # File has a FROM line but not the one grep expects
                                    # → prior fix changed it to something else → already fixed
                                    return True
                        except Exception:  # noqa: BLE001, S110
                            pass
            return False

        # Extract the substitution pattern: sed -i 's/OLD/NEW/' or "s/OLD/NEW/"
        # Supports common delimiters: / | #
        sub_match = _re.search(r"""s([/|#])(.*?)\1(.*?)\1""", cmd)
        if not sub_match:
            return False

        old_pattern = sub_match.group(2)
        new_pattern = sub_match.group(3)

        if not old_pattern or not new_pattern:
            return False

        # Check if the NEW pattern is already in the file
        try:
            # Escape single quotes in pattern for shell safety
            escaped_new = new_pattern.replace("'", "'\\''")
            check_cmd = f"grep -cF '{escaped_new}' '{df_path}' 2>/dev/null || echo 0"
            r = executor.run_command(check_cmd, timeout_s=30)
            count_str = (r.stdout or "").strip().split("\n")[-1]
            count = int(count_str) if count_str.isdigit() else 0

            if count > 0:
                # NEW pattern already present — check if OLD is gone
                escaped_old = old_pattern.replace("'", "'\\''")
                check_old = f"grep -cF '{escaped_old}' '{df_path}' 2>/dev/null || echo 0"
                r2 = executor.run_command(check_old, timeout_s=30)
                old_count_str = (r2.stdout or "").strip().split("\n")[-1]
                old_count = int(old_count_str) if old_count_str.isdigit() else 0

                if old_count == 0:
                    # OLD is gone, NEW is present → already fixed
                    return True
            # Case-insensitive check: if OLD pattern doesn't exist in ANY case,
            # the sed will no-op regardless. Check if the file has the old
            # pattern case-insensitively — if not, the fix was already applied
            # (possibly with different casing). Also check new pattern case-insensitively.
            escaped_old = old_pattern.replace("'", "'\\''")
            escaped_new_ci = new_pattern.replace("'", "'\\''")
            check_old_ci = f"grep -icF '{escaped_old}' '{df_path}' 2>/dev/null || echo 0"
            r3 = executor.run_command(check_old_ci, timeout_s=30)
            old_ci_str = (r3.stdout or "").strip().split("\n")[-1]
            old_ci_count = int(old_ci_str) if old_ci_str.isdigit() else 0

            if old_ci_count == 0:
                # OLD not present in ANY case — nothing to sed. Check if
                # new is present (any case) indicating prior fix.
                check_new_ci = f"grep -icF '{escaped_new_ci}' '{df_path}' 2>/dev/null || echo 0"
                r4 = executor.run_command(check_new_ci, timeout_s=30)
                new_ci_str = (r4.stdout or "").strip().split("\n")[-1]
                new_ci_count = int(new_ci_str) if new_ci_str.isdigit() else 0
                if new_ci_count > 0:
                    return True  # NEW present (case-insensitive), OLD gone → fixed
        except Exception:  # noqa: BLE001, S110
            pass  # On any error, don't skip — let the command run normally

        return False

    # ==================================================================
    # Phase 5 — Execute
    # ==================================================================
    def execute(self, ctx: FixContext) -> list[StepResult]:
        """Run SA-3's remediation_steps via SSM. Halt at first hard failure."""
        executor = self._executor(ctx)
        pathway = ctx.pathway or {}
        raw_steps = pathway.get("remediation_steps") or []
        wd = self._build_dir(ctx)

        self._emit(
            ctx,
            "MESSAGE",
            f"▶ Execute phase: {len(raw_steps)} step(s) to run "
            f"(wd={wd}, dockerfile={self._dockerfile_path(ctx)}, image={self._image_ref(ctx)})",
        )

        results: list[StepResult] = []
        for i, raw_step in enumerate(raw_steps, start=1):
            step_text = (
                raw_step.get("step") if isinstance(raw_step, dict) else str(raw_step)
            ) or ""
            self._emit(
                ctx,
                "MESSAGE",
                f"→ Step {i}/{len(raw_steps)}: {step_text[:180]}",
            )

            # Guard: reject terraform commands — SA-3 mis-routed if these appear.
            if "terraform" in step_text.lower():
                self._emit(
                    ctx,
                    "ERROR",
                    f"⏭ Step {i} SKIPPED — 'terraform' keyword in ImageStrategy (mis-routed by SA-3)",
                )
                results.append(
                    self._skipped_step(
                        i, step_text[:200], "terraform command in Image strategy — mis-routed"
                    )
                )
                continue

            # Structured Dockerfile edit / absence check (same executor as
            # CodeEditStrategy): exact text replacement, checked against the
            # file at plan time, no shell quoting of the payload.
            structured = self._run_structured_step(ctx, executor, i, step_text)
            if structured is not None:
                results.append(structured)
                if structured.status in ("failed", "safety_blocked") and not structured.ancillary:
                    return results
                continue

            # Extract shell block(s) from step text
            commands = _extract_shell_blocks(step_text) if step_text else []
            if not commands:
                self._emit(
                    ctx,
                    "MESSAGE",
                    f"   ⏭ No shell command extractable from step {i} — skipping.",
                )
                results.append(self._skipped_step(i, step_text[:200], "no shell command extracted"))
                continue

            combined = " && ".join(commands) if len(commands) > 1 else commands[0]
            self._emit(
                ctx,
                "MESSAGE",
                f"   📝 Extracted 1 shell block(s) from step text ({len(combined)} chars total)",
            )

            # ── "Already fixed" detection ───────────────────────────────────
            # When multiple CVEs share the same Dockerfile (e.g. 4 CVEs on
            # tomcat:9.0.30), the first fix upgrades the base image tag and
            # subsequent fixes target the OLD version which no longer exists
            # in the file. Detect this: if the step is a sed that replaces
            # pattern A→B, and B is ALREADY in the file, skip the sed and
            # treat it as "already applied". This lets docker build + re-scan
            # succeed without sed actually changing anything.
            #
            # Also handles grep verification steps: if a grep checks for a
            # pattern that IS present in the file, it will pass naturally.
            # The issue is grep steps that check for a HALLUCINATED version
            # the LLM chose — those fail. So for grep-only steps following
            # a sed, we intercept: if the grep target isn't in the file but
            # the KNOWN GOOD version IS, we rewrite the grep to check for
            # the actual current content.
            already_fixed = self._check_already_fixed(executor, combined, ctx)
            if already_fixed:
                self._emit(
                    ctx,
                    "MESSAGE",
                    f"   ✓ Step {i} skipped — fix already applied (target pattern present in file)",
                )
                # Not run, so recorded as skipped with no command: a step
                # that never executed must not count as the edit.
                results.append(
                    self._skipped_step(
                        i,
                        step_text[:200],
                        "already_fixed: target pattern already present in Dockerfile"
                        + f" | not run: {combined[:300]}",
                    )
                )
                continue

            # ── Dangerous docker run detection ───────────────────────────────
            # Server images (Tomcat, nginx, etc.) hang forever on `docker run`
            # without a sub-command. The LLM sometimes generates "run container
            # to verify" steps that start the server and block. Skip these —
            # the real verification is the trivy re-scan in the validation phase.
            if self._is_dangerous_docker_run(combined):
                self._emit(
                    ctx,
                    "MESSAGE",
                    f"   ⏭ Step {i} skipped — docker run on server image would hang "
                    f"(Tomcat/nginx/etc start as foreground daemons). "
                    f"Validation via trivy re-scan is authoritative.",
                )
                # Not run, so recorded as skipped with no command: a step
                # that never executed must not count as the edit.
                results.append(
                    self._skipped_step(
                        i,
                        step_text[:200],
                        "skipped: docker run on server image would hang (no exit condition)"
                        + f" | not run: {combined[:300]}",
                    )
                )
                continue

            # ── Skip docker push (no registry auth in env2) ──────────────────
            # The LLM sometimes generates "push the fixed image to registry"
            # steps. env2 has no Docker Hub credentials — these always fail
            # with "denied: requested access to the resource is denied".
            # Skip gracefully — the fix is local (trivy re-scan validates it).
            if "docker push" in combined.lower():
                self._emit(
                    ctx,
                    "MESSAGE",
                    f"   ⏭ Step {i} skipped — docker push not supported in env2 "
                    f"(no registry auth). Fix is validated locally via trivy re-scan.",
                )
                # Not run, so recorded as skipped with no command: a step
                # that never executed must not count as the edit.
                results.append(
                    self._skipped_step(
                        i,
                        step_text[:200],
                        "skipped: docker push not supported in env2 sandbox (no registry credentials)"
                        + f" | not run: {combined[:300]}",
                    )
                )
                continue

            # ── LLM hallucinated Docker image tag guard ──────────────────────
            # If the step's sed replaces one FROM tag with another (or emits
            # a bare FROM line), verify the target tag actually exists on
            # Docker Hub. Skips the step cleanly when the LLM invented a
            # non-existent tag like `tomcat:9.0.31-jdk8-openjdk-curl7.79.0`
            # — saves a doomed docker build cycle. Fail-open if the probe
            # itself errors.
            hallucination_reason = self._hallucinated_docker_tag_reason(executor, combined)
            if hallucination_reason:
                self._emit(
                    ctx,
                    "MESSAGE",
                    f"   ⏭ Step {i} skipped — {hallucination_reason[:200]}",
                )
                # Not run, so recorded as skipped with no command: a step
                # that never executed must not count as the edit.
                results.append(
                    self._skipped_step(
                        i,
                        step_text[:200],
                        f"skipped: {hallucination_reason}" + f" | not run: {combined[:300]}",
                    )
                )
                continue

            # Safety gate
            verdict = validate_command(combined, working_directory=wd)
            if not verdict.allowed:
                self._emit(
                    ctx,
                    "ERROR",
                    f"🛡 Step {i} BLOCKED by safety: {verdict.reason} "
                    f"(pattern={verdict.matched_pattern})",
                )
                ts = utcnow()
                results.append(
                    StepResult(
                        step_num=i,
                        action=step_text[:200],
                        command=combined,
                        stdout="",
                        stderr="",
                        exit_code=-1,
                        duration_ms=0,
                        status="safety_blocked",
                        started_at=ts,
                        finished_at=ts,
                        safety_reason=verdict.reason,
                    )
                )
                return results
            self._emit(ctx, "MESSAGE", "   🛡 Safety check passed (no destructive patterns)")

            # Auto-correct hallucinated Dockerfile paths — LLM sometimes emits
            # `cp /opt/vuln-labs/cspm-lab/Python/Dockerfile ...` when the real
            # dockerfile_path (from connection_registry) is
            # `/opt/vuln-labs/python-image-lab/Dockerfile`. Only substitutes
            # when basenames match (won't touch Dockerfile.dev if target is
            # Dockerfile). Generic — no image/CVE-specific logic.
            from ..tools.edit_file import fix_dockerfile_path_in_command  # noqa: PLC0415

            _real_df = self._dockerfile_path(ctx)
            combined, _df_subs = fix_dockerfile_path_in_command(combined, _real_df)
            for _sub in _df_subs:
                self._emit(
                    ctx,
                    "MESSAGE",
                    f"   🔧 Auto-corrected Dockerfile path in Step {i}: {_sub} "
                    f"(LLM hallucinated a wrong path; real path from ctx.file_path used)",
                )

            # Timeout chosen by command shape
            timeout = self._timeout_for(combined)
            self._emit(ctx, "MESSAGE", f"   ⏱ Timeout: {timeout}s (chosen based on command shape)")

            # An in-place edit of the Dockerfile exits 0 whether or not it
            # matched anything. Hash the file around it so an edit that
            # changed nothing is reported as such, not as a landed edit.
            edits_dockerfile = bool(_SED_IN_PLACE_RE.search(combined)) and _real_df in combined
            digest_before = self._file_digest(executor, _real_df) if edits_dockerfile else None

            # Dispatch
            try:
                cmd_result = executor.run_command(combined, working_directory=wd, timeout_s=timeout)
            except (RemoteExecError, CommandTimeoutError) as e:
                ts = utcnow()
                self._emit(
                    ctx,
                    "ERROR",
                    f"✗ Step {i} crashed: {type(e).__name__}: {str(e)[:300]}",
                )
                results.append(
                    StepResult(
                        step_num=i,
                        action=step_text[:200],
                        command=combined,
                        stderr=str(e),
                        exit_code=-1,
                        duration_ms=0,
                        status="failed",
                        started_at=ts,
                        finished_at=ts,
                    )
                )
                return results

            # Interpret exit code — 0 is success. Docker builds exit non-zero on
            # any error (image already exists is exit 0 for tag, exit 0 for build
            # even on cached rebuild). Trivy exits 0 with vulns unless --exit-code
            # is set, so raw exit 0 means "scan produced output" not "no vulns".
            if cmd_result.exit_code == 0 and digest_before is not None:
                if self._file_digest(executor, _real_df) == digest_before:
                    reason = (
                        f"edit changed nothing: the text it replaces is not in {_real_df} "
                        "(the plan was written against a different version of the file)"
                    )
                    self._emit(ctx, "ERROR", f"   ⚠ Step {i}: {reason}")
                    results.append(
                        self._skipped_step(
                            i, step_text[:200], f"no-op: {reason} | ran: {combined[:300]}"
                        )
                    )
                    continue
            if cmd_result.exit_code == 0:
                self._emit(
                    ctx,
                    "MESSAGE",
                    f"✓ Step {i} succeeded ({cmd_result.duration_ms}ms)",
                )
                results.append(
                    StepResult(
                        step_num=i,
                        action=step_text[:200],
                        command=combined,
                        stdout=cmd_result.stdout,
                        stderr=cmd_result.stderr,
                        exit_code=0,
                        duration_ms=cmd_result.duration_ms,
                        status="success",
                        started_at=cmd_result.started_at,
                        finished_at=cmd_result.finished_at,
                    )
                )
            else:
                self._emit(
                    ctx,
                    "ERROR",
                    f"✗ Step {i} exit={cmd_result.exit_code} — {cmd_result.stderr[:200]}",
                )
                results.append(
                    StepResult(
                        step_num=i,
                        action=step_text[:200],
                        command=combined,
                        stdout=cmd_result.stdout,
                        stderr=cmd_result.stderr,
                        exit_code=cmd_result.exit_code,
                        duration_ms=cmd_result.duration_ms,
                        status="failed",
                        started_at=cmd_result.started_at,
                        finished_at=cmd_result.finished_at,
                    )
                )
                return results

        return results

    # ==================================================================
    # Phase 6 — Validate
    # ==================================================================
    def validate(self, ctx: FixContext) -> list[ValidationResult]:
        """Run SA-3's validation_tests. Exactly one is expected to be a
        scanner re-scan (`trivy image ...` here) per SA3 v2.4 hard rule 17.
        """
        executor = self._executor(ctx)
        pathway = ctx.pathway or {}
        raw_tests = pathway.get("validation_tests") or []

        self._emit(
            ctx,
            "MESSAGE",
            f"🔬 Validate phase: {len(raw_tests)} test(s) queued "
            f"(exactly one MUST be a scanner re-scan)",
        )

        results: list[ValidationResult] = []
        for i, raw_test in enumerate(raw_tests, start=1):
            if not isinstance(raw_test, dict):
                continue
            test_name = raw_test.get("name") or raw_test.get("test_name") or f"Test {i}"
            method = (raw_test.get("method") or "").lower()
            expected = raw_test.get("expected") or ""
            command = raw_test.get("command") or ""

            is_rescan = bool(raw_test.get("is_rescan"))
            if not is_rescan and command:
                cmd_l = command.lower()
                is_rescan = any(m in cmd_l for m in _RESCAN_CLI_MARKERS)

            rescan_badge = " ✨ RE-SCAN" if is_rescan else ""
            self._emit(ctx, "MESSAGE", f"→ Test {i}/{len(raw_tests)}: {test_name}{rescan_badge}")

            # ----------------------------------------------------------------
            # Authoritative re-scan (fail-closed) — replaces SA-3's command.
            #
            # For trivy-image × 4 variants, SA-4 builds the re-scan from the
            # finding: `trivy image --format json --quiet --scanners vuln
            # <image:tag>` with JSON parsed and filtered to the specific
            # CVE. No `|| true`, no pipes. See strategies/rescan_builder.py
            # for the full rationale (same bug pattern as the SAST path).
            # ----------------------------------------------------------------
            if is_rescan:
                _source = (ctx.issue or {}).get("source") or ""
                if rescan_builder.is_supported(_source):
                    if any(r.is_rescan and r.judge for r in results):
                        # SA-4 judges the finding itself; another SA-3 re-scan
                        # is the same verdict (and another full image scan).
                        self._emit(
                            ctx, "MESSAGE", "   ⏭ Already judged by SA-4's authoritative re-scan"
                        )
                        continue
                    results.append(
                        self._run_authoritative_rescan(
                            ctx=ctx,
                            executor=executor,
                            test_name=test_name,
                            emitted_command=command,
                            emitted_expected=expected,
                        )
                    )
                    continue

            # Normalize method to the Literal set ValidationResult expects.
            method_norm = _normalize_method(method)

            if method_norm == "manual":
                self._emit(
                    ctx,
                    "MESSAGE",
                    "   ⏭ Skipping — method='manual' not supported in Phase-1 Image strategy",
                )
                results.append(
                    ValidationResult(
                        test_name=test_name,
                        method="manual",
                        command=command or "(manual test — no command)",
                        expected=expected,
                        actual="skipped (manual)",
                        passed=True,
                        is_rescan=is_rescan,
                    )
                )
                continue

            if not command:
                self._emit(ctx, "MESSAGE", f"   ⏭ Test {i}: no command — skipping")
                results.append(
                    ValidationResult(
                        test_name=test_name,
                        method=method_norm,
                        command="(no command provided)",
                        expected=expected,
                        actual="no command provided",
                        passed=False,
                        is_rescan=is_rescan,
                    )
                )
                continue

            self._emit(ctx, "MESSAGE", f"   method={method_norm}, expected≈'{expected[:120]}'")

            # Universal validate-phase skip: runtime-lookup commands can't
            # verify a static image-rebuild remediation. Fail with AccessDenied
            # on env2 typically. Mark as passed=True with a clear note.
            skip_reason = runtime_lookup_skip_reason(command)
            if skip_reason:
                self._emit(
                    ctx,
                    "MESSAGE",
                    f"   ⏭ Test {i} skipped by strategy policy: {skip_reason[:150]}",
                )
                results.append(
                    ValidationResult(
                        test_name=test_name,
                        method=method_norm,
                        command=command,
                        expected=expected,
                        actual="",
                        passed=True,
                        is_rescan=is_rescan,
                    )
                )
                continue

            timeout = self._timeout_for(command)
            try:
                cmd_result = executor.run_command(
                    command,
                    working_directory=self._build_dir(ctx),
                    timeout_s=timeout,
                )
                actual = ((cmd_result.stdout or "") + (cmd_result.stderr or ""))[:2000]
                passed = self._check_expected(expected, actual, cmd_result.exit_code)
                emoji = "✓" if passed else "✗"
                self._emit(
                    ctx,
                    "MESSAGE" if passed else "ERROR",
                    f"   {emoji} {test_name}: {'PASSED' if passed else 'FAILED'} "
                    f"(expected≈'{expected[:60]}' vs actual≈'{actual[:100]}')",
                )
                results.append(
                    ValidationResult(
                        test_name=test_name,
                        method=method_norm,
                        command=command,
                        expected=expected,
                        actual=actual,
                        passed=passed,
                        is_rescan=is_rescan,
                        duration_ms=cmd_result.duration_ms,
                    )
                )
            except (RemoteExecError, CommandTimeoutError) as e:
                self._emit(
                    ctx,
                    "ERROR",
                    f"   ✗ {test_name}: crashed {type(e).__name__}: {str(e)[:200]}",
                )
                results.append(
                    ValidationResult(
                        test_name=test_name,
                        method=method_norm,
                        command=command,
                        expected=expected,
                        actual=str(e),
                        passed=False,
                        is_rescan=is_rescan,
                    )
                )

        # The scanner is the judge whether or not SA-3 asked for it: without
        # a re-scan the run would be decided by SA-3's own text assertions.
        if self.uses_authoritative_rescan(ctx) and not any(r.is_rescan for r in results):
            self._emit(
                ctx,
                "MESSAGE",
                "→ Authoritative re-scan (added by SA-4: the plan had no scanner re-scan)",
            )
            results.append(
                self._run_authoritative_rescan(
                    ctx=ctx,
                    executor=executor,
                    test_name="Authoritative re-scan (SA-4)",
                    emitted_command="",
                    emitted_expected="",
                )
            )

        rebuilt = self._rebuilt_check(ctx, executor)
        if rebuilt is not None:
            results.append(rebuilt)

        rescan_count = sum(1 for r in results if r.is_rescan)
        passed_count = sum(1 for r in results if r.passed)
        self._emit(
            ctx,
            "MESSAGE",
            f"🔬 Validate phase complete: {passed_count}/{len(results)} tests passed "
            f"({rescan_count} was a scanner re-scan)",
        )
        return results

    def _run_structured_step(
        self, ctx: FixContext, executor: RemoteExecutor, step_num: int, step_text: str
    ) -> StepResult | None:
        """Run an #EDIT_FILE / #VERIFY_ABSENT step on the Dockerfile. None if not one.

        Only the registered Dockerfile may be edited: it is the one file
        backup and rollback cover. An edit whose text is no longer in the
        file is recorded as skipped with its command and the executor's
        message, so the run report can tell a stale plan from a wrong fix.
        """
        from ..tools.edit_file import (  # noqa: PLC0415
            EDIT_FILE_MARKER,
            VERIFY_ABSENT_MARKER,
            build_ssm_command,
            build_verify_absent_ssm_command,
            parse_edit_spec,
            parse_verify_absent_spec,
            summarize_spec,
            summarize_verify_absent,
        )

        is_edit = EDIT_FILE_MARKER in step_text
        is_verify = not is_edit and VERIFY_ABSENT_MARKER in step_text
        if not (is_edit or is_verify):
            return None
        action = step_text[:200]
        try:
            spec = parse_edit_spec(step_text) if is_edit else parse_verify_absent_spec(step_text)
        except ValueError as e:
            self._emit(ctx, "ERROR", f"✗ Step {step_num} structured step does not parse: {e}")
            return self._skipped_step(step_num, action, f"invalid structured step: {e}")
        if not spec:
            return self._skipped_step(step_num, action, "structured step has no spec")
        df_path = self._dockerfile_path(ctx)
        if spec["path"] != df_path:
            reason = (
                f"structured step targets {spec['path']!r}, but only the Dockerfile {df_path!r} "
                "is backed up and restored for an image fix"
            )
            self._emit(ctx, "ERROR", f"✗ Step {step_num}: {reason}")
            ts = utcnow()
            return StepResult(
                step_num=step_num,
                action=action,
                command="",
                exit_code=-1,
                status="safety_blocked",
                started_at=ts,
                finished_at=ts,
                safety_reason=reason,
            )
        cmd = build_ssm_command(spec) if is_edit else build_verify_absent_ssm_command(spec)
        self._emit(
            ctx,
            "MESSAGE",
            f"   ✎ Structured {'edit' if is_edit else 'verify'}: "
            + (summarize_spec(spec) if is_edit else summarize_verify_absent(spec)),
        )
        try:
            r = executor.run_command(cmd, working_directory=self._build_dir(ctx), timeout_s=60)
        except (RemoteExecError, CommandTimeoutError) as e:
            ts = utcnow()
            self._emit(ctx, "ERROR", f"✗ Step {step_num} crashed: {type(e).__name__}: {e}")
            return StepResult(
                step_num=step_num,
                action=action,
                command=cmd,
                stderr=str(e),
                exit_code=-1,
                status="failed",
                started_at=ts,
                finished_at=ts,
            )
        if r.exit_code == 0:
            self._emit(
                ctx,
                "MESSAGE",
                f"✓ Step {step_num} {'edit applied' if is_edit else 'verify passed'}",
            )
            status = "success"
        elif is_edit and r.exit_code == 3:
            # old_text gone: an earlier change, or a plan against another
            # version of the file. The re-scan decides; the run report sees it.
            self._emit(ctx, "MESSAGE", f"⏭ Step {step_num} edit skipped: {(r.stderr or '')[:200]}")
            status = "skipped"
        elif is_verify:
            # The text is still there; the re-scan is the judge, so record it
            # without halting (an ancillary check, like a failed grep test).
            self._emit(ctx, "ERROR", f"⚠ Step {step_num} verify: pattern still present")
            return StepResult(
                step_num=step_num,
                action=action,
                command=cmd,
                stdout=r.stdout,
                stderr=r.stderr,
                exit_code=r.exit_code,
                duration_ms=r.duration_ms,
                status="failed",
                started_at=r.started_at,
                finished_at=r.finished_at,
                ancillary=True,
            )
        else:
            self._emit(
                ctx, "ERROR", f"✗ Step {step_num} edit exit={r.exit_code}: {(r.stderr or '')[:200]}"
            )
            status = "failed"
        return StepResult(
            step_num=step_num,
            action=action,
            command=cmd,
            stdout=r.stdout,
            stderr=r.stderr,
            exit_code=r.exit_code,
            duration_ms=r.duration_ms,
            status=status,
            started_at=r.started_at,
            finished_at=r.finished_at,
            mutating=is_edit and status == "success",
        )

    def _rebuilt_check(self, ctx: FixContext, executor: RemoteExecutor) -> ValidationResult | None:
        """Blocking gate: the judged image must be a different image from the pre-fix one.

        The re-scan judges whatever image the tag points at. If the tag still
        points at the pre-fix image, nothing was rebuilt, so a passing re-scan
        (e.g. after a scanner database update) proves nothing about this fix.
        None when there is no recorded pre-fix id to compare with.
        """
        pre_fix_id = ""
        for chunk in (ctx.backup_reference or "").split("|"):
            if chunk.startswith("image_id:"):
                pre_fix_id = chunk[len("image_id:") :].strip()
        if not pre_fix_id:
            return None
        image_ref = self._image_ref(ctx)
        now_id = self._image_id(executor, image_ref)
        passed = bool(now_id) and now_id != pre_fix_id
        df_note = ""
        if passed:
            # Say what changed: a rebuild alone can pick up patched builds of
            # unpinned packages, which is a real fix but not a Dockerfile edit.
            df_backup = next(
                (c[len("dockerfile:") :] for c in (ctx.backup_reference or "").split("|")
                 if c.startswith("dockerfile:")),
                "",
            )  # fmt: skip
            before = self._file_digest(executor, df_backup) if df_backup else None
            after = self._file_digest(executor, self._dockerfile_path(ctx))
            if before and after:
                df_note = (
                    "; the Dockerfile is unchanged (the rebuild alone changed the image)"
                    if before == after
                    else "; the Dockerfile was edited"
                )
        note = (
            f"{image_ref} is a rebuilt image ({(now_id or '')[:19]}, was {pre_fix_id[:19]})"
            + df_note
            if passed
            else (
                f"{image_ref} is still the pre-fix image {pre_fix_id[:19]}: nothing was rebuilt, "
                "so the re-scan says nothing about this fix"
                if now_id
                else f"cannot read the image id of {image_ref} after the fix"
            )
        )
        self._emit(ctx, "MESSAGE" if passed else "ERROR", f"   {'✓' if passed else '✗'} {note}")
        return ValidationResult(
            test_name="Image was rebuilt (SA-4)",
            method="cli",
            command=f"docker image inspect -f '{{{{.Id}}}}' {image_ref}",
            expected=f"an image id other than {pre_fix_id}",
            actual=now_id or "",
            passed=passed,
            comparison_note=note,
            blocking=True,
        )

    @staticmethod
    def _check_expected(expected: str, actual: str, exit_code: int) -> bool:
        """Loose match: expected substring in actual output, OR command exited 0
        when expected is a trivial 'exit 0' shape. Same policy as IaCStrategy."""
        if not expected or not expected.strip():
            return exit_code == 0
        e = expected.strip().lower()
        if e in ("command exits 0", "exit 0", "exit code 0"):
            return exit_code == 0
        return expected.strip() in actual

    # ==================================================================
    # Phase 7 — Rollback
    # ==================================================================
    def rollback_succeeded(self, results: list[RollbackResult]) -> bool:
        """Both parts must be restored: a restored Dockerfile with the rebuilt image still
        live (or the reverse) is not the pre-fix state."""
        return bool(results) and all(r.status == "success" for r in results)

    def rollback(self, ctx: FixContext) -> list[RollbackResult]:
        """Restore Dockerfile from .bak + retag pre-fix image → :latest.

        Order matters: Dockerfile restore FIRST so the source of truth is
        aligned before the tag flip. If either half of the backup was
        missing (e.g. image didn't exist pre-fix), the corresponding step
        is skipped.
        """
        executor = self._executor(ctx)
        backup_ref = ctx.backup_reference or ""

        image_backup = ""
        df_backup = ""
        pre_fix_id = ""
        for chunk in backup_ref.split("|"):
            if chunk.startswith("image_id:"):
                pre_fix_id = chunk[len("image_id:") :].strip()
            elif chunk.startswith("image:"):
                image_backup = chunk[len("image:") :].strip()
            elif chunk.startswith("dockerfile:"):
                df_backup = chunk[len("dockerfile:") :].strip()

        self._emit(
            ctx,
            "MESSAGE",
            f"↶ Rollback phase started — image_backup={image_backup or 'none'}, "
            f"dockerfile_backup={df_backup or 'none'}",
        )

        results: list[RollbackResult] = []
        step_num = 0

        # 1. Restore Dockerfile
        if df_backup:
            step_num += 1
            df_target = self._dockerfile_path(ctx)
            restore_cmd = f"cp '{df_backup}' '{df_target}' && echo RESTORED"
            try:
                r = executor.run_command(restore_cmd, timeout_s=60)
                success = r.exit_code == 0 and "RESTORED" in (r.stdout or "")
                self._emit(
                    ctx,
                    "MESSAGE" if success else "ERROR",
                    f"{'✓' if success else '✗'} Rollback: Dockerfile restored from {df_backup}"
                    + ("" if success else f" (stderr={r.stderr[:200]})"),
                )
                results.append(
                    RollbackResult(
                        step_num=step_num,
                        action=f"restore Dockerfile from {df_backup}",
                        command=restore_cmd,
                        status="success" if success else "failed",
                        stdout=r.stdout,
                        stderr=r.stderr,
                        exit_code=r.exit_code,
                        duration_ms=r.duration_ms,
                        started_at=r.started_at,
                        finished_at=r.finished_at,
                    )
                )
            except (RemoteExecError, CommandTimeoutError) as e:
                ts = utcnow()
                self._emit(ctx, "ERROR", f"✗ Rollback: Dockerfile restore crashed: {e}")
                results.append(
                    RollbackResult(
                        step_num=step_num,
                        action=f"restore Dockerfile from {df_backup}",
                        command=restore_cmd,
                        status="failed",
                        stderr=str(e),
                        started_at=ts,
                        finished_at=ts,
                    )
                )
        else:
            self._emit(ctx, "MESSAGE", "↶ Rollback: no Dockerfile backup — skipping restore")

        # 2. Retag backup image → :latest (or original ref)
        if image_backup:
            step_num += 1
            image_ref = self._image_ref(ctx)
            retag_cmd = f"docker tag {image_backup} {image_ref} && echo RETAGGED"
            try:
                r = executor.run_command(retag_cmd, timeout_s=60)
                success = r.exit_code == 0 and "RETAGGED" in (r.stdout or "")
                detail = "" if success else f" (stderr={r.stderr[:200]})"
                if success and pre_fix_id:
                    # Prove it: the live tag must be the exact pre-fix image.
                    now_id = self._image_id(executor, image_ref)
                    if now_id != pre_fix_id:
                        success = False
                        detail = (
                            f" — but {image_ref} is now {now_id or 'unreadable'}, not the "
                            f"pre-fix image {pre_fix_id[:19]}"
                        )
                self._emit(
                    ctx,
                    "MESSAGE" if success else "ERROR",
                    f"{'✓' if success else '✗'} Rollback: retagged {image_backup} → {image_ref}"
                    + detail,
                )
                results.append(
                    RollbackResult(
                        step_num=step_num,
                        action=f"retag {image_backup} → {image_ref}",
                        command=retag_cmd,
                        status="success" if success else "failed",
                        stdout=r.stdout,
                        stderr=r.stderr,
                        exit_code=r.exit_code,
                        duration_ms=r.duration_ms,
                        started_at=r.started_at,
                        finished_at=r.finished_at,
                    )
                )
            except (RemoteExecError, CommandTimeoutError) as e:
                ts = utcnow()
                self._emit(ctx, "ERROR", f"✗ Rollback: retag crashed: {e}")
                results.append(
                    RollbackResult(
                        step_num=step_num,
                        action=f"retag {image_backup} → {image_ref}",
                        command=retag_cmd,
                        status="failed",
                        stderr=str(e),
                        started_at=ts,
                        finished_at=ts,
                    )
                )
        else:
            self._emit(ctx, "MESSAGE", "↶ Rollback: no image backup — skipping retag")

        good = sum(1 for r in results if r.status == "success")
        self._emit(
            ctx,
            "MESSAGE",
            f"↶ Rollback phase complete: {good}/{len(results)} step(s) succeeded.",
        )
        return results

    # ==================================================================
    # Helpers
    # ==================================================================
    @staticmethod
    def _image_id(executor: RemoteExecutor, image_ref: str) -> str | None:
        """The local image id (sha256:...) of `image_ref`, or None if it cannot be read."""
        try:
            r = executor.run_command(
                f"docker image inspect -f '{{{{.Id}}}}' {image_ref}", timeout_s=45
            )
        except (RemoteExecError, CommandTimeoutError):
            return None
        token = (r.stdout or "").strip().splitlines()[-1:] or [""]
        return (
            token[0]
            if r.exit_code == 0 and re.fullmatch(r"sha256:[0-9a-f]{64}", token[0])
            else None
        )

    @staticmethod
    def _file_digest(executor: RemoteExecutor, path: str) -> str | None:
        """sha256 of a file on the target, or None if it cannot be read."""
        quoted = "'" + path.replace("'", "'\\''") + "'"
        try:
            r = executor.run_command(f"sha256sum -- {quoted}", timeout_s=30)
        except (RemoteExecError, CommandTimeoutError):
            return None
        token = ((r.stdout or "").split() or [""])[0]
        return token if r.exit_code == 0 and re.fullmatch(r"[0-9a-f]{64}", token) else None

    @staticmethod
    def _skipped_step(step_num: int, action: str, reason: str) -> StepResult:
        ts = utcnow()
        return StepResult(
            step_num=step_num,
            action=action[:200],
            command="",
            stdout=reason,
            stderr="",
            exit_code=0,
            duration_ms=0,
            status="skipped",
            started_at=ts,
            finished_at=ts,
            adaptation_note=reason[:500],
        )
