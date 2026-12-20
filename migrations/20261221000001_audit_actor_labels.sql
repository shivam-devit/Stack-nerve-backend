-- Audit display labels (decision approved 2026-12-21): audit listings show the actor's
-- username and the organization's slug, resolved for a whole page in one call (no N+1).
--
-- Usernames and slugs are immutable (users_guard_identity trigger; slug never updated), so
-- resolving them at read time always shows the value that was current when the event was
-- written. Only labels are returned, never other user or organization columns.
--
-- Visibility follows the reader's scope:
--   * PlatformAuditScope: labels for any user or organization in the requested ids;
--   * organization scope: users of that organization, platform staff (users without an
--     organization, e.g. the Super Admin who created it) and that organization's own slug.
-- Any other context is refused.

CREATE FUNCTION stacknerve.audit_labels(p_user_ids uuid[], p_org_ids uuid[])
    RETURNS TABLE (id uuid, kind text, label text)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path = stacknerve, pg_temp
    AS $$
DECLARE
    v_platform boolean := stacknerve.ctx_platform_audit();
    v_org uuid := stacknerve.ctx_org();
BEGIN
    IF NOT v_platform AND v_org IS NULL THEN
        RAISE EXCEPTION 'audit read scope required' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF cardinality(p_user_ids) > 200 OR cardinality(p_org_ids) > 200 THEN
        RAISE EXCEPTION 'too many ids' USING ERRCODE = 'program_limit_exceeded';
    END IF;
    RETURN QUERY
        SELECT u.id, 'user'::text, u.username
        FROM stacknerve.users u
        WHERE u.id = ANY (p_user_ids)
          AND (v_platform OR u.organization_id = v_org OR u.organization_id IS NULL)
        UNION ALL
        SELECT o.id, 'organization'::text, o.slug
        FROM stacknerve.organizations o
        WHERE o.id = ANY (p_org_ids)
          AND (v_platform OR o.id = v_org);
END
$$;
