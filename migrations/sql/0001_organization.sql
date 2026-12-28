-- organization: tenants and their subscriptions.
--
-- How tenant isolation works
--   1. The API/worker sets app.tenant_id and app.user_id for each transaction.
--   2. Every tenant table has FORCE ROW LEVEL SECURITY, so rows of any other
--      tenant are invisible and cannot be written. With nothing set, the
--      policies match no rows (fail closed).
--   3. Child tables reference parents by (tenant_id, id). Foreign key checks
--      ignore RLS, so without this a row could point at another tenant's row.

CREATE SCHEMA organization;
GRANT USAGE ON SCHEMA organization TO cspm_app, cspm_worker, cspm_definer;

CREATE FUNCTION organization.current_tenant_id() RETURNS uuid
    LANGUAGE sql STABLE PARALLEL SAFE
    AS $$ SELECT nullif(current_setting('app.tenant_id', true), '')::uuid $$;
REVOKE ALL ON FUNCTION organization.current_tenant_id() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION organization.current_tenant_id()
    TO cspm_app, cspm_worker, cspm_definer;

-- Migrations call this for every table with a tenant_id. GRANTs still decide
-- which login can do what: the policy only decides which rows.
CREATE FUNCTION organization.protect_tenant_table(p_table regclass) RETURNS void
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
    AS $$
    BEGIN
        EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY', p_table);
        EXECUTE format(
            'CREATE POLICY tenant_rows ON %s TO cspm_app, cspm_worker
                 USING (tenant_id = organization.current_tenant_id())
                 WITH CHECK (tenant_id = organization.current_tenant_id())', p_table);
    END $$;
REVOKE ALL ON FUNCTION organization.protect_tenant_table(regclass) FROM PUBLIC;

CREATE TABLE organization.tenants (
    id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name                    text NOT NULL CHECK (length(btrim(name)) BETWEEN 2 AND 100),
    require_second_approver boolean NOT NULL DEFAULT true,
    created_at              timestamptz NOT NULL DEFAULT now()
);

-- One per tenant, created at sign-up. Limits are not enforced yet (Phase 5).
CREATE TABLE organization.subscriptions (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id          uuid NOT NULL UNIQUE REFERENCES organization.tenants (id) ON DELETE CASCADE,
    plan               text NOT NULL DEFAULT 'trial'
                       CHECK (plan IN ('trial', 'starter', 'business', 'enterprise')),
    status             text NOT NULL DEFAULT 'active'
                       CHECK (status IN ('active', 'past_due', 'cancelled')),
    max_cloud_accounts integer CHECK (max_cloud_accounts > 0),
    trial_ends_at      timestamptz,
    created_at         timestamptz NOT NULL DEFAULT now()
);

-- Tenants are matched on id, not tenant_id, so their policy is written out.
-- The one that lets people see their other organisations is in 0002.
ALTER TABLE organization.tenants ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY current_tenant ON organization.tenants TO cspm_app, cspm_worker
    USING (id = organization.current_tenant_id())
    WITH CHECK (id = organization.current_tenant_id());
CREATE POLICY definer ON organization.tenants TO cspm_definer USING (true) WITH CHECK (true);

SELECT organization.protect_tenant_table('organization.subscriptions');
CREATE POLICY definer ON organization.subscriptions TO cspm_definer USING (true) WITH CHECK (true);

GRANT SELECT ON organization.tenants TO cspm_app, cspm_worker;
GRANT UPDATE (require_second_approver) ON organization.tenants TO cspm_app;
GRANT SELECT ON organization.subscriptions TO cspm_app;
GRANT SELECT, INSERT ON organization.tenants, organization.subscriptions TO cspm_definer;
