-- Run ONCE in each new database, as an administrator, after roles.sql and
-- before the first migration. The API tests run this file too.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
-- public only holds extensions. Every table is in one of the eight schemas.
CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public;
GRANT USAGE ON SCHEMA public TO cspm_owner, cspm_app, cspm_worker;
