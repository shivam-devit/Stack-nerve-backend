-- StackNerve local platform database bootstrap (psql script).
--
-- Creates ONLY:
--   roles     sn_migrator (schema owner, runs migrations)  and  sn_app (runtime, DML only)
--   database  stack_nerve_development (created owned by sn_migrator; an existing database owned by
--             sn_migrator or by the superuser running this script is reused unchanged)
--   schemas   stacknerve (platform tables)  and  stacknerve_migrations (migration history)
--
-- Safety properties:
--   * Never drops, renames or overwrites anything. Safe to re-run (idempotent).
--   * Refuses to continue if an existing role with one of these names is privileged
--     (superuser/createrole/createdb/replication/bypassrls), or if the database already
--     exists owned by any role other than sn_migrator or the superuser running the script.
--   * Does not touch any other database or role.
--   * Passwords are entered interactively with psql's \password, which sends only a SCRAM
--     hash to the server: the cleartext never appears in server logs or shell history.
--     Passwords are set only when a role is created by this run; existing roles keep theirs.
--
-- Run it as a PostgreSQL superuser (e.g. the "postgres" role created by the installer),
-- connected to the "postgres" maintenance database:
--
--   & "C:\Program Files\PostgreSQL\18\bin\psql.exe" -h localhost -p 5432 -U postgres -d postgres -f db\bootstrap\local-bootstrap.sql
--
-- Optional psql variables (-v name=value): db_name, app_role, migrator_role.
-- Non-interactive use (throwaway/CI clusters only): -v app_password=... -v migrator_password=...
-- (passed in cleartext as ALTER ROLE ... PASSWORD; avoid on shared servers).

\set ON_ERROR_STOP on
\pset footer off

\if :{?db_name}
\else
  \set db_name stack_nerve_development
\endif
\if :{?app_role}
\else
  \set app_role sn_app
\endif
\if :{?migrator_role}
\else
  \set migrator_role sn_migrator
\endif

\echo '== StackNerve bootstrap: database' :db_name ', roles' :migrator_role ',' :app_role

-- ---------------------------------------------------------------------------------------
-- Preconditions
-- ---------------------------------------------------------------------------------------
SELECT rolsuper AS is_superuser FROM pg_roles WHERE rolname = current_user \gset
\if :is_superuser
\else
  \echo 'ERROR: run this script as a PostgreSQL superuser (e.g. -U postgres).'
  DO $$ BEGIN RAISE EXCEPTION 'StackNerve bootstrap: superuser required'; END $$;
\endif

SELECT
  NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'migrator_role') AS create_migrator,
  NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_role')      AS create_app,
  NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'db_name')    AS create_db,
  :'app_role' <> :'migrator_role'                                       AS distinct_roles
\gset

\if :distinct_roles
\else
  DO $$ BEGIN RAISE EXCEPTION 'StackNerve bootstrap: app_role and migrator_role must differ'; END $$;
\endif

SELECT EXISTS (
  SELECT 1 FROM pg_roles
  WHERE rolname IN (:'app_role', :'migrator_role')
    AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
) AS unsafe_existing_role \gset
\if :unsafe_existing_role
  \echo 'ERROR: an existing role named' :app_role 'or' :migrator_role 'has elevated privileges. Refusing to continue.'
  DO $$ BEGIN RAISE EXCEPTION 'StackNerve bootstrap: existing role is privileged'; END $$;
\endif

SELECT EXISTS (
  SELECT 1 FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba
  WHERE d.datname = :'db_name' AND r.rolname NOT IN (:'migrator_role', current_user)
) AS foreign_database \gset
\if :foreign_database
  \echo 'ERROR: database' :db_name 'exists but is owned by an unexpected role. Refusing to continue.'
  DO $$ BEGIN RAISE EXCEPTION 'StackNerve bootstrap: database owned by another role'; END $$;
\endif

-- ---------------------------------------------------------------------------------------
-- Roles (least privilege, no inheritance, bounded connections)
-- ---------------------------------------------------------------------------------------
\if :create_migrator
  CREATE ROLE :"migrator_role" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT
    NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 5;
  \if :{?migrator_password}
    ALTER ROLE :"migrator_role" PASSWORD :'migrator_password';
  \else
    \echo 'Set a password for' :migrator_role '(store it in .env as DATABASE_MIGRATOR_PASSWORD):'
    \password :migrator_role
  \endif
\else
  \echo 'Role' :migrator_role 'already exists: attributes and password left unchanged.'
\endif

\if :create_app
  CREATE ROLE :"app_role" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT
    NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 30;
  \if :{?app_password}
    ALTER ROLE :"app_role" PASSWORD :'app_password';
  \else
    \echo 'Set a password for' :app_role '(store it in .env as DATABASE_APP_PASSWORD):'
    \password :app_role
  \endif
\else
  \echo 'Role' :app_role 'already exists: attributes and password left unchanged.'
\endif

-- ---------------------------------------------------------------------------------------
-- Database
-- ---------------------------------------------------------------------------------------
\if :create_db
  CREATE DATABASE :"db_name" OWNER :"migrator_role" ENCODING 'UTF8' TEMPLATE template0;
\else
  \echo 'Database' :db_name 'already exists: reused, ownership unchanged.'
\endif

REVOKE ALL ON DATABASE :"db_name" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db_name" TO :"app_role", :"migrator_role";
ALTER ROLE :"app_role"      IN DATABASE :"db_name" SET search_path = stacknerve;
ALTER ROLE :"migrator_role" IN DATABASE :"db_name" SET search_path = stacknerve;

-- ---------------------------------------------------------------------------------------
-- Schemas and default privileges (inside the StackNerve database only)
-- ---------------------------------------------------------------------------------------
\connect :"db_name"
\set ON_ERROR_STOP on

REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE SCHEMA IF NOT EXISTS stacknerve AUTHORIZATION :"migrator_role";
CREATE SCHEMA IF NOT EXISTS stacknerve_migrations AUTHORIZATION :"migrator_role";
REVOKE ALL ON SCHEMA stacknerve FROM PUBLIC;
REVOKE ALL ON SCHEMA stacknerve_migrations FROM PUBLIC;

-- Runtime role: may use objects in "stacknerve", may never create, alter or drop them,
-- and has no access to the migration history schema.
GRANT USAGE ON SCHEMA stacknerve TO :"app_role";
ALTER DEFAULT PRIVILEGES FOR ROLE :"migrator_role" IN SCHEMA stacknerve
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO :"app_role";
ALTER DEFAULT PRIVILEGES FOR ROLE :"migrator_role" IN SCHEMA stacknerve
  GRANT USAGE, SELECT ON SEQUENCES TO :"app_role";
ALTER DEFAULT PRIVILEGES FOR ROLE :"migrator_role" IN SCHEMA stacknerve
  GRANT EXECUTE ON FUNCTIONS TO :"app_role";
ALTER DEFAULT PRIVILEGES FOR ROLE :"migrator_role" REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

\echo '== StackNerve bootstrap complete. Next: fill in .env, then run: cargo run --bin stacknerve-migrate'
