-- Phase 1 foundation migration.
--
-- Verifies the explicit migration pipeline and the least-privilege layout created by
-- db/bootstrap/local-bootstrap.sql. It intentionally creates no product tables:
-- organizations, users, RBAC and connections arrive in later, approved phases.
--
-- Runs as the migration role (owner of the `stacknerve` schema), with
-- search_path = stacknerve set by the bootstrap script.

DO $$
BEGIN
    IF current_schema() IS DISTINCT FROM 'stacknerve' THEN
        RAISE EXCEPTION
            'expected search_path to resolve to schema "stacknerve", got "%"; run db/bootstrap/local-bootstrap.sql first',
            current_schema();
    END IF;
END
$$;

COMMENT ON SCHEMA stacknerve IS
    'StackNerve platform metadata. Owned by the migration role; the runtime role has DML only.';
