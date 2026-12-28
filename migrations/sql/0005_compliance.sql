-- compliance: frameworks, their controls, and results per account.

CREATE SCHEMA compliance;
GRANT USAGE ON SCHEMA compliance TO cspm_app, cspm_worker;

-- Shared by every tenant. seed.py fills these from seeds/frameworks/*.json.
CREATE TABLE compliance.frameworks (
    id       text PRIMARY KEY,
    provider text NOT NULL CHECK (provider IN ('aws', 'azure', 'gcp')),
    name     text NOT NULL,
    version  text NOT NULL,
    sections jsonb NOT NULL
);

CREATE TABLE compliance.controls (
    framework_id text NOT NULL REFERENCES compliance.frameworks (id) ON DELETE CASCADE,
    control_id   text NOT NULL,
    position     integer NOT NULL,
    section_id   text NOT NULL,
    title        text NOT NULL,
    description  text NOT NULL,
    level        smallint NOT NULL CHECK (level IN (1, 2)),
    assessment   text NOT NULL CHECK (assessment IN ('automated', 'manual')),
    PRIMARY KEY (framework_id, control_id)
);

-- Which policies provide evidence for a control
CREATE TABLE compliance.policy_controls (
    policy_id    text NOT NULL REFERENCES security.security_policies (id) ON DELETE CASCADE,
    framework_id text NOT NULL,
    control_id   text NOT NULL,
    PRIMARY KEY (policy_id, framework_id, control_id),
    FOREIGN KEY (framework_id, control_id)
        REFERENCES compliance.controls (framework_id, control_id) ON DELETE CASCADE
);
CREATE INDEX ON compliance.policy_controls (framework_id, control_id);

-- Phase 2, not written yet: a dated record for audits. Until then the API
-- works out results from security.check_results on each request.
CREATE TABLE compliance.assessments (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        uuid NOT NULL,
    cloud_account_id uuid NOT NULL,
    framework_id     text NOT NULL,
    control_id       text NOT NULL,
    status           text NOT NULL CHECK (status IN ('pass', 'fail', 'manual', 'not_assessed')),
    assessed_at      timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (framework_id, control_id)
        REFERENCES compliance.controls (framework_id, control_id),
    FOREIGN KEY (tenant_id, cloud_account_id)
        REFERENCES cloud.cloud_accounts (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON compliance.assessments
    (tenant_id, cloud_account_id, framework_id, control_id, assessed_at DESC);

SELECT organization.protect_tenant_table('compliance.assessments');

GRANT SELECT ON ALL TABLES IN SCHEMA compliance TO cspm_app, cspm_worker;
GRANT INSERT ON compliance.assessments TO cspm_worker;
