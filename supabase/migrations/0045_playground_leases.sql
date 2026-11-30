-- 0045_playground_leases.sql
--
-- One row per ephemeral remediation playground (a short-lived EC2 instance
-- launched from the golden AMI for one pipeline run). See
-- apps/api/app/services/playground/ and
-- docs/architecture/ephemeral-playground-design.md.
--
-- This is NOT the same as public.run_leases (migration 0044). That table says
-- who is fixing on an instance right now. This one says which instance belongs
-- to which run, and caps how many playgrounds exist at once.
--
-- How the caps are enforced without advisory locks (every supabase-py call is a
-- separate HTTP request, so a session lock would not survive):
--   owner_key  UNIQUE   the run id while the lease is active, NULL after release.
--                       One active playground per run.
--   slot_key   UNIQUE   'slot-1' .. 'slot-N' while active, NULL after release.
--                       A claim inserts the first free slot with
--                       ON CONFLICT DO NOTHING, so N is a hard cap.
--
-- Lives in public only, like run_leases: public, dev and demo pipelines share the
-- same AWS account and quotas, so they must share one capacity table.
--
-- Apply: paste into the Supabase SQL Editor (dev project first).
CREATE TABLE IF NOT EXISTS public.playground_leases (
  id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     text,
  owner_run_id  text        NOT NULL,
  owner_key     text        UNIQUE,
  slot_key      text        UNIQUE,
  slot          integer,
  status        text        NOT NULL DEFAULT 'provisioning'
                CHECK (status IN ('provisioning', 'ready', 'releasing', 'released', 'failed')),
  instance_id   text,
  ami_id        text,
  name_prefix   text        NOT NULL,
  labs          text        NOT NULL DEFAULT '',
  cloud_applied boolean     NOT NULL DEFAULT false,
  created_at    timestamptz NOT NULL DEFAULT now(),
  ready_at      timestamptz,
  last_used_at  timestamptz,
  expires_at    timestamptz NOT NULL,
  released_at   timestamptz,
  error         text
);
CREATE INDEX IF NOT EXISTS idx_playground_leases_status ON public.playground_leases (status);
CREATE INDEX IF NOT EXISTS idx_playground_leases_owner_run ON public.playground_leases (owner_run_id);
COMMENT ON TABLE public.playground_leases IS
  'Ephemeral remediation playgrounds (one EC2 per pipeline run). See apps/api/app/services/playground/.';
ALTER TABLE public.playground_leases ENABLE ROW LEVEL SECURITY;  -- service_role only; no policies
GRANT ALL ON public.playground_leases TO service_role;
