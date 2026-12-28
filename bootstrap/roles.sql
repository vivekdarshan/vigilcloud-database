-- Run ONCE per PostgreSQL cluster, as an administrator, connected to the
-- "postgres" database. Needs psql variables: db, owner_pw, app_pw, worker_pw.
--
--   cspm_owner    owns the schemas, runs migrations and seeds
--   cspm_app      the API's login        (RLS always applies)
--   cspm_worker   the worker's login     (RLS always applies)
--   cspm_definer  cannot log in; owns the few functions that must work before
--                 a tenant is known (sign-in, claiming a job)
--
-- None of them is a superuser or has BYPASSRLS.
\set ON_ERROR_STOP on

CREATE ROLE cspm_owner   LOGIN   PASSWORD :'owner_pw'  NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE cspm_app     LOGIN   PASSWORD :'app_pw'    NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE cspm_worker  LOGIN   PASSWORD :'worker_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE cspm_definer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;

-- Lets migrations hand functions to cspm_definer without inheriting its access
GRANT cspm_definer TO cspm_owner WITH INHERIT FALSE, SET TRUE;

CREATE DATABASE :"db" OWNER cspm_owner;
REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db" TO cspm_app, cspm_worker;
