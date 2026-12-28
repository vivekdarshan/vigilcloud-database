-- operations: scan jobs (also the job queue), notifications and the audit log.

CREATE SCHEMA operations;
GRANT USAGE ON SCHEMA operations TO cspm_app, cspm_worker, cspm_definer;

CREATE TABLE operations.scan_jobs (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           uuid NOT NULL,
    cloud_account_id    uuid NOT NULL,
    trigger             text NOT NULL CHECK (trigger IN ('manual', 'scheduled')),
    -- partial: finished, but some services or regions could not be read
    status              text NOT NULL DEFAULT 'queued'
                        CHECK (status IN ('queued', 'running', 'succeeded', 'partial', 'failed')),
    requested_by        uuid,
    queued_at           timestamptz NOT NULL DEFAULT now(),
    started_at          timestamptz,
    finished_at         timestamptz,
    resources_scanned   integer,
    findings_found      integer,
    error               text,
    attempts            integer NOT NULL DEFAULT 0,
    locked_by           text,
    lease_expires_at    timestamptz,
    -- Live progress. Holds counts only, never customer data.
    progress            jsonb,
    progress_updated_at timestamptz,
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, cloud_account_id)
        REFERENCES cloud.cloud_accounts (tenant_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX one_active_scan_per_account ON operations.scan_jobs (cloud_account_id)
    WHERE status IN ('queued', 'running');
CREATE INDEX ON operations.scan_jobs (queued_at) WHERE status IN ('queued', 'running');
CREATE INDEX ON operations.scan_jobs (tenant_id, cloud_account_id, queued_at DESC);

-- Snapshots and evidence outlive the scan that captured them
ALTER TABLE cloud.resource_snapshots ADD FOREIGN KEY (tenant_id, scan_job_id)
    REFERENCES operations.scan_jobs (tenant_id, id) ON DELETE SET NULL (scan_job_id);
CREATE INDEX ON cloud.resource_snapshots (scan_job_id);
ALTER TABLE security.finding_evidence ADD FOREIGN KEY (tenant_id, scan_job_id)
    REFERENCES operations.scan_jobs (tenant_id, id) ON DELETE SET NULL (scan_job_id);
CREATE INDEX ON security.finding_evidence (scan_job_id);

CREATE TABLE operations.notifications (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        uuid NOT NULL REFERENCES organization.tenants (id) ON DELETE CASCADE,
    type             text NOT NULL,
    severity         text,
    title            text NOT NULL,
    message          text NOT NULL,
    finding_id       uuid,
    cloud_account_id uuid,
    created_at       timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, finding_id)
        REFERENCES security.security_findings (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, cloud_account_id)
        REFERENCES cloud.cloud_accounts (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON operations.notifications (tenant_id, created_at DESC);

-- Read state is per person
CREATE TABLE operations.notification_reads (
    tenant_id       uuid NOT NULL,
    notification_id uuid NOT NULL,
    user_id         uuid NOT NULL,
    read_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (notification_id, user_id),
    FOREIGN KEY (tenant_id, notification_id)
        REFERENCES operations.notifications (tenant_id, id) ON DELETE CASCADE
);

-- Append-only: no login is granted UPDATE or DELETE. actor_name is a copy, so
-- entries stay readable after a user is removed.
CREATE TABLE operations.audit_logs (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES organization.tenants (id),
    actor_id    uuid,
    actor_name  text NOT NULL,
    action      text NOT NULL,
    target_type text,
    target_id   text,
    ip          text,
    details     jsonb NOT NULL DEFAULT '{}',
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON operations.audit_logs (tenant_id, created_at DESC, id);

SELECT organization.protect_tenant_table(t) FROM unnest(ARRAY[
    'operations.scan_jobs', 'operations.notifications', 'operations.notification_reads',
    'operations.audit_logs']::regclass[]) t;

---------------------------------------------------------------- grants

GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA operations TO cspm_app;

GRANT SELECT ON operations.scan_jobs TO cspm_worker;
GRANT UPDATE (status, finished_at, resources_scanned, findings_found, error, locked_by,
              lease_expires_at, progress, progress_updated_at) ON operations.scan_jobs TO cspm_worker;
GRANT SELECT, INSERT ON operations.notifications TO cspm_worker;
-- The worker can add audit entries but not read them
GRANT INSERT ON operations.audit_logs TO cspm_worker;

---------------------------------------------------------------- job queue
-- Claiming a job has to look across tenants. These two functions are the only
-- way to do that, and they return nothing but IDs. The worker then sets
-- app.tenant_id and does everything else under Row-Level Security.

CREATE POLICY definer ON operations.scan_jobs      TO cspm_definer USING (true) WITH CHECK (true);
CREATE POLICY definer ON cloud.cloud_accounts TO cspm_definer USING (true) WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE ON operations.scan_jobs TO cspm_definer;
GRANT SELECT ON cloud.cloud_accounts TO cspm_definer;

-- Takes the oldest waiting scan. If a worker died, its scan becomes available
-- again when the lease runs out, up to p_max_attempts times.
CREATE FUNCTION operations.worker_claim_scan(
    p_worker text, p_lease interval, p_max_attempts integer)
    RETURNS TABLE (scan_id uuid, tenant_id uuid, cloud_account_id uuid, attempt integer)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
    BEGIN
        UPDATE operations.scan_jobs r
           SET status = 'failed', finished_at = now(), locked_by = NULL, lease_expires_at = NULL,
               error = 'The scan stopped unexpectedly several times. Try again.'
         WHERE r.status = 'running' AND r.lease_expires_at < now() AND r.attempts >= p_max_attempts;

        RETURN QUERY
        UPDATE operations.scan_jobs r
           SET status = 'running', attempts = r.attempts + 1, locked_by = p_worker,
               started_at = now(), lease_expires_at = now() + p_lease
         WHERE r.id = (
                SELECT q.id FROM operations.scan_jobs q
                 WHERE q.status = 'queued'
                    OR (q.status = 'running' AND q.lease_expires_at < now())
                 ORDER BY q.queued_at
                 LIMIT 1
                 FOR UPDATE SKIP LOCKED)
        RETURNING r.id, r.tenant_id, r.cloud_account_id, r.attempts;
    END $$;

-- Queues a scan for each connected account not scanned (or tried) recently
CREATE FUNCTION operations.worker_enqueue_due_scans(p_every interval)
    RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
    DECLARE n integer;
    BEGIN
        INSERT INTO operations.scan_jobs (tenant_id, cloud_account_id, trigger)
        SELECT a.tenant_id, a.id, 'scheduled'
          FROM cloud.cloud_accounts a
         WHERE a.status = 'connected'
           AND a.connected_at < now() - p_every
           AND NOT EXISTS (SELECT 1 FROM operations.scan_jobs r
                            WHERE r.cloud_account_id = a.id
                              AND (r.status IN ('queued', 'running') OR r.queued_at > now() - p_every))
        ON CONFLICT DO NOTHING;
        GET DIAGNOSTICS n = ROW_COUNT;
        RETURN n;
    END $$;

GRANT CREATE ON SCHEMA operations TO cspm_definer;
ALTER FUNCTION operations.worker_claim_scan(text, interval, integer) OWNER TO cspm_definer;
ALTER FUNCTION operations.worker_enqueue_due_scans(interval) OWNER TO cspm_definer;
REVOKE CREATE ON SCHEMA operations FROM cspm_definer;

SET LOCAL ROLE cspm_definer;
REVOKE ALL ON FUNCTION operations.worker_claim_scan(text, interval, integer),
                       operations.worker_enqueue_due_scans(interval) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION operations.worker_claim_scan(text, interval, integer),
                          operations.worker_enqueue_due_scans(interval) TO cspm_worker;
RESET ROLE;
