-- StackNerve Phase 3 customer-database FIXTURES (local testing only; synthetic data).
--
-- Creates ONLY (never drops or overwrites anything; safe to re-run):
--   roles      sn_fixture_owner (NOLOGIN, owns fixture objects)
--              sn_fixture_app   (LOGIN, SELECT + UPDATE only: what StackNerve connects as)
--   databases  sn_fixture_tenant_a, sn_fixture_tenant_b, sn_fixture_tenant_c (schema "shop")
--              sn_fixture_bench (2,000 tables with foreign keys, for discovery benchmarks)
--
-- tenant_a and tenant_c are identical; tenant_b deliberately drifts (wider numeric type,
-- an extra column, a missing index) so compatibility checks have something to find.
--
-- Run as a PostgreSQL superuser against the maintenance database:
--   & "C:\Program Files\PostgreSQL\18\bin\psql.exe" -h localhost -p 5432 -U postgres -d postgres `
--       -v fixture_password=<the FIXTURE_DATABASE_PASSWORD value from .env> -f db\fixtures\customer-fixtures.sql

\set ON_ERROR_STOP on
\pset footer off
\if :{?fixture_password}
\else
  \echo 'fixture_password is required: -v fixture_password=...'
  \quit
\endif

SELECT 'CREATE ROLE sn_fixture_owner NOLOGIN'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sn_fixture_owner') \gexec
SELECT 'CREATE ROLE sn_fixture_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 40'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sn_fixture_app') \gexec
ALTER ROLE sn_fixture_app PASSWORD :'fixture_password';

SELECT format('CREATE DATABASE %I OWNER sn_fixture_owner', d)
FROM unnest(ARRAY['sn_fixture_tenant_a', 'sn_fixture_tenant_b', 'sn_fixture_tenant_c', 'sn_fixture_bench']) AS d
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = d) \gexec

-- ---------------------------------------------------------------- tenant databases
\set tenant sn_fixture_tenant_a
\set drift false
\ir tenant-schema.sql
\set tenant sn_fixture_tenant_b
\set drift true
\ir tenant-schema.sql
\set tenant sn_fixture_tenant_c
\set drift false
\ir tenant-schema.sql

-- ---------------------------------------------------------------- benchmark catalog
\connect sn_fixture_bench
SET ROLE sn_fixture_owner;
CREATE SCHEMA IF NOT EXISTS bench;
-- One statement per object (autocommit) keeps lock usage small.
SELECT format('CREATE TABLE IF NOT EXISTS bench.t%s (id bigint PRIMARY KEY, parent_id bigint, code text NOT NULL UNIQUE, '
              'amount numeric(12,2), created_at timestamptz NOT NULL DEFAULT now(), payload jsonb)', i)
FROM generate_series(1, 2000) AS i \gexec
-- Each table references its "parent" (i/2): a binary tree of 1,999 foreign keys.
SELECT format('ALTER TABLE bench.t%s ADD CONSTRAINT t%s_parent_fk FOREIGN KEY (parent_id) REFERENCES bench.t%s (id)', i, i, i / 2)
FROM generate_series(2, 2000) AS i
WHERE NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = format('t%s_parent_fk', i)) \gexec
SELECT format('CREATE INDEX IF NOT EXISTS t%s_parent_idx ON bench.t%s (parent_id)', i, i)
FROM generate_series(2, 2000) AS i \gexec
GRANT CONNECT ON DATABASE sn_fixture_bench TO sn_fixture_app;
GRANT USAGE ON SCHEMA bench TO sn_fixture_app;
GRANT SELECT ON ALL TABLES IN SCHEMA bench TO sn_fixture_app;
RESET ROLE;

\echo 'customer fixtures ready'
