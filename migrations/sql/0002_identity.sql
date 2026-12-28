-- identity: users, roles, permissions, memberships, invitations and sessions.

CREATE SCHEMA identity;
GRANT USAGE ON SCHEMA identity TO cspm_app, cspm_worker, cspm_definer;

CREATE FUNCTION identity.current_user_id() RETURNS uuid
    LANGUAGE sql STABLE PARALLEL SAFE
    AS $$ SELECT nullif(current_setting('app.user_id', true), '')::uuid $$;
REVOKE ALL ON FUNCTION identity.current_user_id() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION identity.current_user_id() TO cspm_app, cspm_worker, cspm_definer;

---------------------------------------------------------------- roles and permissions
-- The same for every tenant. Custom roles per tenant come with Phase 5.

CREATE TABLE identity.permissions (
    key         text PRIMARY KEY CHECK (key ~ '^[a-z_]+:[a-z_]+$'),
    description text NOT NULL
);

CREATE TABLE identity.roles (
    key         text PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    description text NOT NULL
);

CREATE TABLE identity.role_permissions (
    role_key       text NOT NULL REFERENCES identity.roles (key) ON DELETE CASCADE,
    permission_key text NOT NULL REFERENCES identity.permissions (key) ON DELETE CASCADE,
    PRIMARY KEY (role_key, permission_key)
);

INSERT INTO identity.permissions (key, description) VALUES
    ('dashboard:read',    'View the dashboard'),
    ('accounts:read',     'View cloud accounts and scans'),
    ('accounts:manage',   'Connect, change and disconnect cloud accounts'),
    ('scans:run',         'Start scans'),
    ('assets:read',       'View the asset inventory'),
    ('findings:read',     'View findings'),
    ('findings:manage',   'Change the status of findings'),
    ('compliance:read',   'View compliance results'),
    ('alerts:read',       'View alerts'),
    ('remediations:read', 'View remediation plans'),
    ('settings:manage',   'Change organisation settings'),
    ('members:read',      'View members and roles'),
    ('members:manage',    'Invite, change and remove members'),
    ('owners:manage',     'Add, change and remove owners'),
    ('audit:read',        'View the audit log');

INSERT INTO identity.roles (key, name, description) VALUES
    ('owner',   'Owner',            'Full control, including other owners.'),
    ('admin',   'Administrator',    'Manages cloud accounts, settings and members, but not owners.'),
    ('analyst', 'Security Analyst', 'Runs scans and triages findings.'),
    ('viewer',  'Read-only User',   'Can view everything except the audit log and members.');

INSERT INTO identity.role_permissions (role_key, permission_key)
    SELECT 'owner', key FROM identity.permissions
    UNION ALL
    SELECT 'admin', key FROM identity.permissions WHERE key <> 'owners:manage'
    UNION ALL
    SELECT 'analyst', unnest(ARRAY[
        'dashboard:read', 'accounts:read', 'scans:run', 'assets:read', 'findings:read',
        'findings:manage', 'compliance:read', 'alerts:read', 'remediations:read', 'members:read'])
    UNION ALL
    SELECT 'viewer', unnest(ARRAY[
        'dashboard:read', 'accounts:read', 'assets:read', 'findings:read',
        'compliance:read', 'alerts:read', 'remediations:read']);

---------------------------------------------------------------- people and sessions

-- A person, who may belong to several tenants
CREATE TABLE identity.users (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email         text NOT NULL CHECK (email = lower(email)),
    full_name     text NOT NULL CHECK (length(btrim(full_name)) BETWEEN 1 AND 100),
    password_hash text NOT NULL,
    is_active     boolean NOT NULL DEFAULT true,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (email)
);

CREATE TABLE identity.tenant_members (
    id         uuid NOT NULL PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid NOT NULL REFERENCES organization.tenants (id) ON DELETE CASCADE,
    user_id    uuid NOT NULL REFERENCES identity.users (id) ON DELETE CASCADE,
    role_key   text NOT NULL REFERENCES identity.roles (key),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, user_id)
);
CREATE INDEX ON identity.tenant_members (user_id);

CREATE TABLE identity.invitations (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES organization.tenants (id) ON DELETE CASCADE,
    email       text NOT NULL CHECK (email = lower(email)),
    role_key    text NOT NULL REFERENCES identity.roles (key),
    token_hash  bytea NOT NULL UNIQUE,
    invited_by  uuid NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    accepted_at timestamptz
);
CREATE INDEX ON identity.invitations (tenant_id);

-- Refresh tokens. Only hashes are stored. A family is one sign-in.
CREATE TABLE identity.auth_sessions (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    family_id  uuid NOT NULL,
    user_id    uuid NOT NULL REFERENCES identity.users (id) ON DELETE CASCADE,
    tenant_id  uuid NOT NULL REFERENCES organization.tenants (id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    rotated_at timestamptz,
    revoked_at timestamptz
);
CREATE INDEX ON identity.auth_sessions (family_id);

CREATE TABLE identity.login_attempts (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email      text NOT NULL,
    ip         text NOT NULL,
    succeeded  boolean NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON identity.login_attempts (email, created_at);
CREATE INDEX ON identity.login_attempts (ip, created_at);

---------------------------------------------------------------- row-level security

ALTER TABLE identity.users          ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.tenant_members ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.invitations    ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.auth_sessions  ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.login_attempts ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;

-- Members of the current tenant, plus your own memberships elsewhere (read
-- only, so the app can offer "switch organisation")
CREATE POLICY tenant_rows ON identity.tenant_members TO cspm_app
    USING (tenant_id = organization.current_tenant_id())
    WITH CHECK (tenant_id = organization.current_tenant_id());
CREATE POLICY own_memberships ON identity.tenant_members FOR SELECT TO cspm_app
    USING (user_id = identity.current_user_id());

CREATE POLICY own_tenants ON organization.tenants FOR SELECT TO cspm_app
    USING (EXISTS (SELECT 1 FROM identity.tenant_members m
                   WHERE m.tenant_id = tenants.id AND m.user_id = identity.current_user_id()));

CREATE POLICY visible_users ON identity.users FOR SELECT TO cspm_app
    USING (id = identity.current_user_id()
           OR EXISTS (SELECT 1 FROM identity.tenant_members m
                      WHERE m.user_id = users.id AND m.tenant_id = organization.current_tenant_id()));

CREATE POLICY tenant_rows ON identity.invitations TO cspm_app
    USING (tenant_id = organization.current_tenant_id())
    WITH CHECK (tenant_id = organization.current_tenant_id());

-- cspm_definer is only reachable through the functions below
CREATE POLICY definer ON identity.users          TO cspm_definer USING (true) WITH CHECK (true);
CREATE POLICY definer ON identity.tenant_members TO cspm_definer USING (true) WITH CHECK (true);
CREATE POLICY definer ON identity.invitations    TO cspm_definer USING (true) WITH CHECK (true);
CREATE POLICY definer ON identity.auth_sessions  TO cspm_definer USING (true) WITH CHECK (true);
CREATE POLICY definer ON identity.login_attempts TO cspm_definer USING (true) WITH CHECK (true);

---------------------------------------------------------------- grants

GRANT SELECT ON identity.roles, identity.permissions, identity.role_permissions TO cspm_app;
-- password_hash is deliberately missing: only auth_find_user() can read it
GRANT SELECT (id, email, full_name, is_active, created_at) ON identity.users TO cspm_app;
GRANT SELECT, DELETE ON identity.tenant_members TO cspm_app;
GRANT UPDATE (role_key) ON identity.tenant_members TO cspm_app;
GRANT SELECT, INSERT, DELETE ON identity.invitations TO cspm_app;

GRANT SELECT, INSERT ON identity.users, identity.tenant_members TO cspm_definer;
GRANT SELECT, UPDATE ON identity.invitations TO cspm_definer;
GRANT SELECT, INSERT, UPDATE ON identity.auth_sessions TO cspm_definer;
GRANT SELECT, INSERT, DELETE ON identity.login_attempts TO cspm_definer;

---------------------------------------------------------------- sign-in functions
-- These run before a tenant is known. Each does one narrow thing.

CREATE FUNCTION identity.auth_find_user(p_email text)
    RETURNS TABLE (user_id uuid, full_name text, password_hash text, is_active boolean)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
        SELECT u.id, u.full_name, u.password_hash, u.is_active
        FROM identity.users u WHERE u.email = lower(p_email)
    $$;

-- Creates a person, their organisation and an owner membership together.
-- Raises unique_violation if the email is taken.
CREATE FUNCTION identity.auth_register(
    p_email text, p_full_name text, p_password_hash text, p_tenant_name text,
    OUT user_id uuid, OUT tenant_id uuid)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
    BEGIN
        INSERT INTO identity.users (email, full_name, password_hash)
            VALUES (lower(p_email), btrim(p_full_name), p_password_hash)
            RETURNING id INTO user_id;
        INSERT INTO organization.tenants (name) VALUES (btrim(p_tenant_name))
            RETURNING id INTO tenant_id;
        INSERT INTO organization.subscriptions (tenant_id, trial_ends_at)
            VALUES (auth_register.tenant_id, now() + interval '30 days');
        INSERT INTO identity.tenant_members (tenant_id, user_id, role_key)
            VALUES (auth_register.tenant_id, auth_register.user_id, 'owner');
    END $$;

CREATE FUNCTION identity.auth_record_attempt(p_email text, p_ip text, p_succeeded boolean)
    RETURNS void
    LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
        DELETE FROM identity.login_attempts WHERE created_at < now() - interval '1 day';
        INSERT INTO identity.login_attempts (email, ip, succeeded)
            VALUES (lower(p_email), p_ip, p_succeeded);
    $$;

-- Failures for this email since its last success, and for this IP, in 15 minutes
CREATE FUNCTION identity.auth_recent_failures(
    p_email text, p_ip text, OUT by_email bigint, OUT by_ip bigint)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
        SELECT
            (SELECT count(*) FROM identity.login_attempts a
              WHERE a.email = lower(p_email) AND NOT a.succeeded
                AND a.created_at > now() - interval '15 minutes'
                AND a.created_at > coalesce(
                    (SELECT max(s.created_at) FROM identity.login_attempts s
                      WHERE s.email = lower(p_email) AND s.succeeded), '-infinity')),
            (SELECT count(*) FROM identity.login_attempts a
              WHERE a.ip = p_ip AND NOT a.succeeded
                AND a.created_at > now() - interval '15 minutes')
    $$;

CREATE FUNCTION identity.auth_create_session(
    p_user_id uuid, p_tenant_id uuid, p_token_hash bytea, p_ttl interval)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM identity.tenant_members m JOIN identity.users u ON u.id = m.user_id
                       WHERE m.user_id = p_user_id AND m.tenant_id = p_tenant_id AND u.is_active) THEN
            RAISE EXCEPTION 'not a member' USING ERRCODE = 'insufficient_privilege';
        END IF;
        INSERT INTO identity.auth_sessions (family_id, user_id, tenant_id, token_hash, expires_at)
            VALUES (gen_random_uuid(), p_user_id, p_tenant_id, p_token_hash, now() + p_ttl);
    END $$;

-- Swaps a refresh token for a new one. Returns no row if the token is not
-- usable. Using an already-swapped token after the grace period looks like
-- theft, so it ends the whole sign-in. The grace period covers a page reload
-- that loses the response. The new token keeps the original expiry.
CREATE FUNCTION identity.auth_rotate_session(
    p_old_hash bytea, p_new_hash bytea, p_grace interval)
    RETURNS TABLE (user_id uuid, tenant_id uuid, expires_at timestamptz)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
    DECLARE s identity.auth_sessions;
    BEGIN
        SELECT * INTO s FROM identity.auth_sessions a WHERE a.token_hash = p_old_hash FOR UPDATE;
        IF NOT FOUND OR s.revoked_at IS NOT NULL OR s.expires_at <= now() THEN
            RETURN;
        END IF;
        IF s.rotated_at IS NOT NULL AND s.rotated_at < now() - p_grace THEN
            UPDATE identity.auth_sessions a SET revoked_at = now()
                WHERE a.family_id = s.family_id AND a.revoked_at IS NULL;
            RETURN;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM identity.tenant_members m JOIN identity.users u ON u.id = m.user_id
                       WHERE m.user_id = s.user_id AND m.tenant_id = s.tenant_id AND u.is_active) THEN
            RETURN;
        END IF;
        UPDATE identity.auth_sessions a SET rotated_at = coalesce(a.rotated_at, now()) WHERE a.id = s.id;
        INSERT INTO identity.auth_sessions (family_id, user_id, tenant_id, token_hash, expires_at)
            VALUES (s.family_id, s.user_id, s.tenant_id, p_new_hash, s.expires_at);
        RETURN QUERY SELECT s.user_id, s.tenant_id, s.expires_at;
    END $$;

-- Signs out: ends every token from the same sign-in
CREATE FUNCTION identity.auth_revoke_session(p_token_hash bytea)
    RETURNS TABLE (user_id uuid, tenant_id uuid)
    LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
        UPDATE identity.auth_sessions a SET revoked_at = now()
         WHERE a.revoked_at IS NULL AND a.family_id =
               (SELECT s.family_id FROM identity.auth_sessions s WHERE s.token_hash = p_token_hash);
        SELECT s.user_id, s.tenant_id FROM identity.auth_sessions s WHERE s.token_hash = p_token_hash;
    $$;

CREATE FUNCTION identity.auth_find_invitation(p_token_hash bytea)
    RETURNS TABLE (email text, tenant_name text)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
        SELECT i.email, t.name
        FROM identity.invitations i JOIN organization.tenants t ON t.id = i.tenant_id
        WHERE i.token_hash = p_token_hash AND i.accepted_at IS NULL AND i.expires_at > now()
    $$;

-- Joins the invited person to the tenant, creating their user if needed. For
-- an existing user the API must have checked their password first.
CREATE FUNCTION identity.auth_accept_invitation(
    p_token_hash bytea, p_full_name text, p_password_hash text)
    RETURNS TABLE (user_id uuid, tenant_id uuid, role_key text)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
    DECLARE i identity.invitations; v_user uuid;
    BEGIN
        SELECT * INTO i FROM identity.invitations x
            WHERE x.token_hash = p_token_hash AND x.accepted_at IS NULL AND x.expires_at > now()
            FOR UPDATE;
        IF NOT FOUND THEN RETURN; END IF;
        SELECT u.id INTO v_user FROM identity.users u WHERE u.email = i.email;
        IF v_user IS NULL THEN
            IF p_password_hash IS NULL THEN RETURN; END IF;
            INSERT INTO identity.users (email, full_name, password_hash)
                VALUES (i.email, btrim(p_full_name), p_password_hash) RETURNING id INTO v_user;
        ELSIF p_password_hash IS NOT NULL THEN
            -- The account appeared after the API looked; don't join it unchecked
            RETURN;
        END IF;
        INSERT INTO identity.tenant_members (tenant_id, user_id, role_key)
            VALUES (i.tenant_id, v_user, i.role_key)
            ON CONFLICT ON CONSTRAINT tenant_members_tenant_id_user_id_key DO NOTHING;
        UPDATE identity.invitations x SET accepted_at = now() WHERE x.id = i.id;
        RETURN QUERY SELECT v_user, i.tenant_id, i.role_key;
    END $$;

-- A tenant must always keep an owner. The per-tenant lock stops two owners
-- removing each other at the same moment.
CREATE FUNCTION identity.keep_one_owner() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
    AS $$
    BEGIN
        IF OLD.role_key = 'owner' AND (TG_OP = 'DELETE' OR NEW.role_key <> 'owner') THEN
            PERFORM pg_advisory_xact_lock(hashtextextended(OLD.tenant_id::text, 1));
            IF NOT EXISTS (SELECT 1 FROM identity.tenant_members m
                           WHERE m.tenant_id = OLD.tenant_id AND m.role_key = 'owner' AND m.id <> OLD.id) THEN
                RAISE EXCEPTION 'An organisation must have at least one owner.'
                    USING ERRCODE = 'check_violation', CONSTRAINT = 'keep_one_owner';
            END IF;
        END IF;
        RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
    END $$;
CREATE TRIGGER keep_one_owner BEFORE UPDATE OR DELETE ON identity.tenant_members
    FOR EACH ROW EXECUTE FUNCTION identity.keep_one_owner();

---------------------------------------------------------------- hand over the functions

GRANT CREATE ON SCHEMA identity TO cspm_definer;
ALTER FUNCTION identity.auth_find_user(text) OWNER TO cspm_definer;
ALTER FUNCTION identity.auth_register(text, text, text, text) OWNER TO cspm_definer;
ALTER FUNCTION identity.auth_record_attempt(text, text, boolean) OWNER TO cspm_definer;
ALTER FUNCTION identity.auth_recent_failures(text, text) OWNER TO cspm_definer;
ALTER FUNCTION identity.auth_create_session(uuid, uuid, bytea, interval) OWNER TO cspm_definer;
ALTER FUNCTION identity.auth_rotate_session(bytea, bytea, interval) OWNER TO cspm_definer;
ALTER FUNCTION identity.auth_revoke_session(bytea) OWNER TO cspm_definer;
ALTER FUNCTION identity.auth_find_invitation(bytea) OWNER TO cspm_definer;
ALTER FUNCTION identity.auth_accept_invitation(bytea, text, text) OWNER TO cspm_definer;
REVOKE CREATE ON SCHEMA identity FROM cspm_definer;

-- Functions are executable by everyone unless revoked. cspm_owner can act as
-- cspm_definer, so switch to it to change privileges on its functions.
SET LOCAL ROLE cspm_definer;
REVOKE ALL ON FUNCTION
    identity.auth_find_user(text),
    identity.auth_register(text, text, text, text),
    identity.auth_record_attempt(text, text, boolean),
    identity.auth_recent_failures(text, text),
    identity.auth_create_session(uuid, uuid, bytea, interval),
    identity.auth_rotate_session(bytea, bytea, interval),
    identity.auth_revoke_session(bytea),
    identity.auth_find_invitation(bytea),
    identity.auth_accept_invitation(bytea, text, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    identity.auth_find_user(text),
    identity.auth_register(text, text, text, text),
    identity.auth_record_attempt(text, text, boolean),
    identity.auth_recent_failures(text, text),
    identity.auth_create_session(uuid, uuid, bytea, interval),
    identity.auth_rotate_session(bytea, bytea, interval),
    identity.auth_revoke_session(bytea),
    identity.auth_find_invitation(bytea),
    identity.auth_accept_invitation(bytea, text, text)
    TO cspm_app;
RESET ROLE;
