-- remediation: plans, their tasks and approvals. Phase 4.
-- The platform has read-only access to customer accounts, so nothing creates
-- or runs plans yet.

CREATE SCHEMA remediation;
GRANT USAGE ON SCHEMA remediation TO cspm_app, cspm_worker;

CREATE TABLE remediation.remediation_plans (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         uuid NOT NULL,
    finding_id        uuid NOT NULL,
    status            text NOT NULL DEFAULT 'pending_approval' CHECK (status IN
                      ('pending_approval', 'running', 'verifying', 'completed', 'failed',
                       'rejected', 'cancelled', 'rolled_back')),
    source            text NOT NULL CHECK (source IN ('manual', 'policy', 'ai')),
    summary           text NOT NULL,
    requested_by      uuid NOT NULL,
    requested_by_name text NOT NULL,
    requested_at      timestamptz NOT NULL DEFAULT now(),
    finished_at       timestamptz,
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, finding_id)
        REFERENCES security.security_findings (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON remediation.remediation_plans (tenant_id, requested_at DESC);
CREATE INDEX ON remediation.remediation_plans (tenant_id, finding_id);

CREATE TABLE remediation.remediation_tasks (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL,
    plan_id     uuid NOT NULL,
    position    integer NOT NULL CHECK (position > 0),
    kind        text NOT NULL CHECK (kind IN ('manual', 'cli', 'terraform', 'verification')),
    title       text NOT NULL,
    content     text,
    status      text NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending', 'running', 'completed', 'failed', 'skipped')),
    result      text,
    finished_at timestamptz,
    UNIQUE (plan_id, position),
    FOREIGN KEY (tenant_id, plan_id)
        REFERENCES remediation.remediation_plans (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE remediation.remediation_approvals (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       uuid NOT NULL,
    plan_id         uuid NOT NULL,
    decision        text NOT NULL CHECK (decision IN ('approved', 'rejected')),
    decided_by      uuid NOT NULL,
    decided_by_name text NOT NULL,
    comment         text,
    decided_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (plan_id, decided_by),
    FOREIGN KEY (tenant_id, plan_id)
        REFERENCES remediation.remediation_plans (tenant_id, id) ON DELETE CASCADE
);

SELECT organization.protect_tenant_table(t) FROM unnest(ARRAY[
    'remediation.remediation_plans', 'remediation.remediation_tasks',
    'remediation.remediation_approvals']::regclass[]) t;

-- Read-only until Phase 4 decides who may write what
GRANT SELECT ON ALL TABLES IN SCHEMA remediation TO cspm_app, cspm_worker;
