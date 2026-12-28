-- security: the policy catalogue, findings, risk and resource relationships.

CREATE SCHEMA security;
GRANT USAGE ON SCHEMA security TO cspm_app, cspm_worker;

---------------------------------------------------------------- policy catalogue
-- Shared by every tenant. seed.py fills it from seeds/security_policies.json,
-- which is generated from the checks in vigilcloud-api.

CREATE TABLE security.security_policies (
    id              text PRIMARY KEY,
    provider        text NOT NULL CHECK (provider IN ('aws', 'azure', 'gcp')),
    title           text NOT NULL,
    category        text NOT NULL CHECK (category IN
                    ('misconfiguration', 'exposure', 'identity', 'encryption', 'logging')),
    resource_type   text NOT NULL,
    enabled         boolean NOT NULL DEFAULT true,
    current_version integer NOT NULL CHECK (current_version > 0),
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

-- What a policy said at each point in time, so old findings stay explainable
CREATE TABLE security.policy_versions (
    policy_id    text NOT NULL REFERENCES security.security_policies (id) ON DELETE CASCADE,
    version      integer NOT NULL CHECK (version > 0),
    content      jsonb NOT NULL,
    content_hash text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (policy_id, version)
);

---------------------------------------------------------------- results

-- Latest outcome of each policy on each resource, including passes
CREATE TABLE security.check_results (
    tenant_id        uuid NOT NULL,
    cloud_account_id uuid NOT NULL,
    resource_id      uuid NOT NULL,
    policy_id        text NOT NULL REFERENCES security.security_policies (id),
    -- unknown: the data could not be read, so it is neither a pass nor a fail
    status           text NOT NULL CHECK (status IN ('pass', 'fail', 'not_applicable', 'unknown')),
    reason           text NOT NULL,
    evidence         jsonb NOT NULL DEFAULT '{}',
    -- Result for each compliance control this policy covers, e.g. {"5.2": "fail"}
    controls         jsonb NOT NULL DEFAULT '{}',
    evaluated_at     timestamptz NOT NULL,
    PRIMARY KEY (resource_id, policy_id),
    FOREIGN KEY (tenant_id, resource_id)
        REFERENCES cloud.cloud_resources (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, cloud_account_id)
        REFERENCES cloud.cloud_accounts (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON security.check_results (tenant_id, cloud_account_id);

CREATE TABLE security.security_findings (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        uuid NOT NULL,
    cloud_account_id uuid NOT NULL,
    resource_id      uuid NOT NULL,
    policy_id        text NOT NULL REFERENCES security.security_policies (id),
    title            text NOT NULL,
    description      text NOT NULL,
    severity         text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
    status           text NOT NULL DEFAULT 'open'
                     CHECK (status IN ('open', 'in_progress', 'resolved', 'suppressed')),
    category         text NOT NULL,
    exposure         text NOT NULL DEFAULT 'none'
                     CHECK (exposure IN ('none', 'potential', 'likely', 'confirmed', 'unknown')),
    -- The latest evidence. finding_evidence keeps each earlier version.
    evidence         jsonb NOT NULL DEFAULT '{}',
    compliance_refs  text[] NOT NULL DEFAULT '{}',
    cli_command      text,
    first_seen_at    timestamptz NOT NULL,
    last_seen_at     timestamptz NOT NULL,
    resolved_at      timestamptz,
    UNIQUE (tenant_id, id),
    UNIQUE (resource_id, policy_id),
    FOREIGN KEY (tenant_id, resource_id)
        REFERENCES cloud.cloud_resources (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, cloud_account_id)
        REFERENCES cloud.cloud_accounts (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON security.security_findings (tenant_id, status, severity);
CREATE INDEX ON security.security_findings (tenant_id, cloud_account_id);

CREATE TABLE security.finding_evidence (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL,
    finding_id  uuid NOT NULL,
    scan_job_id uuid,  -- its foreign key is added in 0006
    evidence    jsonb NOT NULL,
    observed_at timestamptz NOT NULL,
    FOREIGN KEY (tenant_id, finding_id)
        REFERENCES security.security_findings (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON security.finding_evidence (tenant_id, finding_id, observed_at DESC);

CREATE TABLE security.finding_events (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid NOT NULL,
    finding_id uuid NOT NULL,
    -- resource_removed: closed because the resource is gone, so it wasn't fixed
    type       text NOT NULL CHECK (type IN
               ('detected', 'status_changed', 'resolved_by_scan', 'resource_removed')),
    actor_id   uuid,
    actor_name text NOT NULL,
    status     text,
    reason     text,
    note       text,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (tenant_id, finding_id)
        REFERENCES security.security_findings (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON security.finding_events (tenant_id, finding_id, created_at);

-- Daily totals behind the dashboard's trend chart
CREATE TABLE security.posture_snapshots (
    tenant_id     uuid NOT NULL REFERENCES organization.tenants (id) ON DELETE CASCADE,
    day           date NOT NULL,
    score         integer NOT NULL,
    critical      integer NOT NULL,
    high          integer NOT NULL,
    medium        integer NOT NULL,
    low           integer NOT NULL,
    informational integer NOT NULL,
    PRIMARY KEY (tenant_id, day)
);

---------------------------------------------------------------- Phase 2, not written yet

-- One finding's risk in context, with the factors that led to the score
CREATE TABLE security.risk_assessments (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     uuid NOT NULL,
    finding_id    uuid NOT NULL,
    score         numeric(5, 2) NOT NULL CHECK (score BETWEEN 0 AND 100),
    factors       jsonb NOT NULL,
    model_version text NOT NULL,
    assessed_at   timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, finding_id)
        REFERENCES security.security_findings (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON security.risk_assessments (tenant_id, finding_id, assessed_at DESC);

-- Edges of the resource graph, e.g. instance -> uses -> security group
CREATE TABLE security.resource_relationships (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id          uuid NOT NULL,
    source_resource_id uuid NOT NULL,
    target_resource_id uuid NOT NULL CHECK (target_resource_id <> source_resource_id),
    type               text NOT NULL,
    attributes         jsonb NOT NULL DEFAULT '{}',
    first_seen_at      timestamptz NOT NULL DEFAULT now(),
    last_seen_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (source_resource_id, target_resource_id, type),
    FOREIGN KEY (tenant_id, source_resource_id)
        REFERENCES cloud.cloud_resources (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, target_resource_id)
        REFERENCES cloud.cloud_resources (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON security.resource_relationships (tenant_id, target_resource_id);

SELECT organization.protect_tenant_table(t) FROM unnest(ARRAY[
    'security.check_results', 'security.security_findings', 'security.finding_evidence',
    'security.finding_events', 'security.posture_snapshots', 'security.risk_assessments',
    'security.resource_relationships']::regclass[]) t;

---------------------------------------------------------------- grants

GRANT SELECT ON ALL TABLES IN SCHEMA security TO cspm_app, cspm_worker;
-- People triage findings; only scans create, resolve or rewrite them
GRANT UPDATE (status) ON security.security_findings TO cspm_app;
GRANT INSERT ON security.finding_events TO cspm_app;

GRANT INSERT, UPDATE, DELETE ON security.check_results, security.resource_relationships TO cspm_worker;
GRANT INSERT, UPDATE ON security.security_findings, security.posture_snapshots TO cspm_worker;
GRANT INSERT ON security.finding_evidence, security.finding_events, security.risk_assessments TO cspm_worker;
