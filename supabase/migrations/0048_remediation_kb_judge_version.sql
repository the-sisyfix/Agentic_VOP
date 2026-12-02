-- =============================================================================
-- 0048 — remediation_kb.judge_version (provenance of "proven")
-- =============================================================================
-- A KB recipe is reused because a past fix run "proved" it. For SAST/SCA
-- scanners that proof came from a re-scan judge that could not fail
-- (`scanner ... | grep -c '<rule>' || true` read as exit 0 = pass), so many
-- existing recipes were never actually proven.
--
-- SA-4 now judges semgrep, serverless, trivy-fs and trivy-image findings with
-- a fail-closed re-scan (app/agents/fixer/strategies/rescan_builder.py,
-- JUDGE_VERSION). Every recipe it captures is stamped with that version, and
-- replay / few-shot retrieval for those scanners only use recipes stamped
-- with the current version.
--
-- Existing rows keep judge_version NULL. Nothing is deleted or deactivated:
-- legacy rows stay for audit, are simply not reused for the judged scanners,
-- and are overwritten in place once the current judge re-proves the same fix.
-- Other scanners (checkov, trivy-os) ignore this column.
-- =============================================================================

ALTER TABLE public.remediation_kb
    ADD COLUMN IF NOT EXISTS judge_version INT;

COMMENT ON COLUMN public.remediation_kb.judge_version IS
    'Version of the SA-4 re-scan judge that proved this recipe (rescan_builder.JUDGE_VERSION). '
    'NULL = captured before the fail-closed judge; not reused for judged scanners.';

CREATE INDEX IF NOT EXISTS idx_remediation_kb_check_judge_active
    ON public.remediation_kb (check_id, judge_version)
    WHERE is_active = TRUE;
