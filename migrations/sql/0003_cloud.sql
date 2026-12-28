-- cloud: accounts, how we connect to them, their resources and history.
-- No table here has anywhere to put cloud credentials. The platform keeps role
-- names and identifiers only, and temporary sessions live in memory.

CREATE SCHEMA cloud;
GRANT USAGE ON SCHEMA cloud TO cspm_app, cspm_worker, cspm_definer;

CREATE TABLE cloud.cloud_accounts (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           uuid NOT NULL REFERENCES organization.tenants (id) ON DELETE CASCADE,
    provider            text NOT NULL CHECK (provider IN ('aws', 'azure', 'gcp')),
    name                text NOT NULL,
    -- AWS account ID, Azure subscription ID or GCP project ID
    provider_account_id text NOT NULL,
    environment         text NOT NULL CHECK (environment IN ('production', 'staging', 'development', 'shared')),
    -- true: scan every region enabled in the account, refreshed on each scan
    scan_all_regions    boolean NOT NULL DEFAULT true,
    regions             text[] NOT NULL,
    status              text NOT NULL CHECK (status IN ('connected', 'pending', 'error', 'disconnected')),
    status_message      text,
    connected_at        timestamptz NOT NULL DEFAULT now(),
    last_scan_at        timestamptz,
    -- Last time every service and region was read without errors
    last_discovery_at   timestamptz,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, provider, provider_account_id),
    CONSTRAINT valid_provider_account_id CHECK (CASE provider
        WHEN 'aws'   THEN provider_account_id ~ '^\d{12}$'
        WHEN 'azure' THEN provider_account_id ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
        WHEN 'gcp'   THEN provider_account_id ~ '^[a-z][a-z0-9-]{4,28}[a-z0-9]$'
    END)
);

-- How the platform gets into an account. Every method is keyless:
--   aws_assume_role          principal = role ARN, external_id = our external ID
--   azure_federated_identity principal = application (client) ID, config = tenant ID
--   gcp_workload_identity    principal = service account email, config = pool provider
CREATE TABLE cloud.cloud_connections (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        uuid NOT NULL,
    cloud_account_id uuid NOT NULL UNIQUE,
    method           text NOT NULL CHECK (method IN
                     ('aws_assume_role', 'azure_federated_identity', 'gcp_workload_identity')),
    principal        text NOT NULL,
    external_id      text UNIQUE,
    config           jsonb NOT NULL DEFAULT '{}',
    checks           jsonb NOT NULL DEFAULT '[]',
    checked_at       timestamptz NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    -- Without an external ID, an AWS role is open to the confused-deputy problem
    CONSTRAINT aws_needs_external_id CHECK (method <> 'aws_assume_role' OR external_id IS NOT NULL),
    FOREIGN KEY (tenant_id, cloud_account_id)
        REFERENCES cloud.cloud_accounts (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON cloud.cloud_connections (tenant_id);

-- An external ID issued for one new connection. It can be used once.
CREATE TABLE cloud.connection_setups (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES organization.tenants (id) ON DELETE CASCADE,
    provider    text NOT NULL CHECK (provider IN ('aws', 'azure', 'gcp')),
    external_id text NOT NULL UNIQUE,
    created_by  uuid NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz
);
CREATE INDEX ON cloud.connection_setups (tenant_id);

-- The inventory. One shape for every provider.
CREATE TABLE cloud.cloud_resources (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id            uuid NOT NULL,
    cloud_account_id     uuid NOT NULL,
    category             text NOT NULL CHECK (category IN
                         ('compute', 'storage', 'database', 'identity', 'network', 'logging')),
    -- The provider's own type, such as AWS::S3::Bucket
    resource_type        text NOT NULL,
    -- The same for every provider, such as storage.bucket
    normalized_type      text NOT NULL CHECK (normalized_type ~ '^[a-z_]+\.[a-z_]+$'),
    provider_resource_id text NOT NULL,
    name                 text NOT NULL,
    region               text NOT NULL,
    -- Region the resource was listed from: 'global' for S3, IAM and CloudTrail
    scope_region         text NOT NULL,
    tags                 jsonb NOT NULL DEFAULT '{}',
    configuration        jsonb NOT NULL,
    -- SHA-256 of configuration and tags. A new value means a new snapshot.
    configuration_hash   text NOT NULL,
    exposure             text NOT NULL DEFAULT 'none'
                         CHECK (exposure IN ('none', 'potential', 'likely', 'confirmed', 'unknown')),
    -- deleted: its scope was read in full and it was gone
    -- not_visible: its region is no longer scanned, so its state is unknown
    lifecycle            text NOT NULL DEFAULT 'active'
                         CHECK (lifecycle IN ('active', 'deleted', 'not_visible')),
    lifecycle_changed_at timestamptz,
    first_seen_at        timestamptz NOT NULL,
    last_seen_at         timestamptz NOT NULL,
    UNIQUE (tenant_id, id),
    UNIQUE (cloud_account_id, resource_type, region, provider_resource_id),
    FOREIGN KEY (tenant_id, cloud_account_id)
        REFERENCES cloud.cloud_accounts (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON cloud.cloud_resources (tenant_id, lifecycle, normalized_type);
CREATE INDEX ON cloud.cloud_resources (tenant_id, name, id);
CREATE INDEX ON cloud.cloud_resources USING gin (tags jsonb_path_ops);

-- A copy of a resource each time its configuration or tags change
CREATE TABLE cloud.resource_snapshots (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id          uuid NOT NULL,
    resource_id        uuid NOT NULL,
    scan_job_id        uuid,  -- its foreign key is added in 0006
    configuration      jsonb NOT NULL,
    tags               jsonb NOT NULL DEFAULT '{}',
    configuration_hash text NOT NULL,
    captured_at        timestamptz NOT NULL,
    FOREIGN KEY (tenant_id, resource_id)
        REFERENCES cloud.cloud_resources (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON cloud.resource_snapshots (tenant_id, resource_id, captured_at DESC);

-- What each scan could and could not read: one row per resource type and
-- region. Resources are only marked deleted when their scope was read in full.
CREATE TABLE cloud.discovery_scopes (
    tenant_id        uuid NOT NULL,
    cloud_account_id uuid NOT NULL,
    resource_type    text NOT NULL,
    region           text NOT NULL,
    complete         boolean NOT NULL,
    error            text,
    last_attempt_at  timestamptz NOT NULL,
    last_success_at  timestamptz,
    PRIMARY KEY (cloud_account_id, resource_type, region),
    FOREIGN KEY (tenant_id, cloud_account_id)
        REFERENCES cloud.cloud_accounts (tenant_id, id) ON DELETE CASCADE
);

SELECT organization.protect_tenant_table(t) FROM unnest(ARRAY[
    'cloud.cloud_accounts', 'cloud.cloud_connections', 'cloud.connection_setups',
    'cloud.cloud_resources', 'cloud.resource_snapshots', 'cloud.discovery_scopes']::regclass[]) t;

---------------------------------------------------------------- grants: API

GRANT SELECT, INSERT, DELETE ON cloud.cloud_accounts TO cspm_app;
GRANT UPDATE (name, environment, scan_all_regions, regions, status, status_message)
    ON cloud.cloud_accounts TO cspm_app;
GRANT SELECT, INSERT ON cloud.cloud_connections, cloud.connection_setups TO cspm_app;
GRANT UPDATE (checks, checked_at) ON cloud.cloud_connections TO cspm_app;
GRANT UPDATE (used_at) ON cloud.connection_setups TO cspm_app;
GRANT SELECT ON cloud.cloud_resources, cloud.resource_snapshots, cloud.discovery_scopes TO cspm_app;

---------------------------------------------------------------- grants: worker

GRANT SELECT ON cloud.cloud_accounts, cloud.cloud_connections TO cspm_worker;
GRANT UPDATE (regions, status, status_message, last_scan_at, last_discovery_at)
    ON cloud.cloud_accounts TO cspm_worker;
GRANT SELECT, INSERT, UPDATE ON cloud.cloud_resources TO cspm_worker;
-- History can't be rewritten
GRANT SELECT, INSERT ON cloud.resource_snapshots TO cspm_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON cloud.discovery_scopes TO cspm_worker;
