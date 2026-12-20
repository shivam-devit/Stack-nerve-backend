-- Audit history is append-only for every non-owner role.
--
-- Default privileges (db/bootstrap/local-bootstrap.sql) give the runtime role full DML on new
-- tables. Row-level security (no UPDATE/DELETE policies) and the reject_mutation triggers
-- already block changes; this removes the privileges themselves, so the runtime role can only
-- INSERT and SELECT audit rows. Grantees are discovered from the catalog, so no role name is
-- hard-coded. The owner (migration role) keeps its privileges; see the documented limitation
-- on local hash chaining against a privileged database attacker.

DO $$
DECLARE
    grantee_name text;
BEGIN
    FOR grantee_name IN
        SELECT DISTINCT g.grantee
        FROM information_schema.role_table_grants g
        WHERE g.table_schema = 'stacknerve'
          AND g.table_name IN ('audit_security_events', 'audit_database_activity',
                               'audit_activity_checkpoints', 'platform_bootstrap')
          AND g.privilege_type IN ('UPDATE', 'DELETE', 'TRUNCATE', 'INSERT')
          AND g.grantee <> current_user
    LOOP
        EXECUTE format(
            'REVOKE UPDATE, DELETE, TRUNCATE ON stacknerve.audit_security_events, '
            'stacknerve.audit_database_activity, stacknerve.audit_activity_checkpoints FROM %I',
            grantee_name);
        -- Bootstrap state is written only by the owner-run bootstrap command.
        EXECUTE format('REVOKE ALL ON stacknerve.platform_bootstrap FROM %I', grantee_name);
    END LOOP;
END
$$;
