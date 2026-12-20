-- Phase 2: identity, organizations, fixed-permission RBAC and audit.
--
-- Runs as the migration role (owner). The runtime role receives DML through the default
-- privileges configured by db/bootstrap/local-bootstrap.sql and is subject to row-level
-- security on every tenant table (owners bypass RLS; the runtime role never owns tables).
--
-- Tenant context is transaction-local (set_config(..., true)) and set by the application
-- before any query (src/db.rs, DbScope). Without context, RLS returns no rows.

-- ---------------------------------------------------------------------------------------
-- Context helpers
-- ---------------------------------------------------------------------------------------
CREATE FUNCTION stacknerve.ctx_org() RETURNS uuid
    LANGUAGE sql STABLE PARALLEL SAFE
    AS $$ SELECT nullif(current_setting('stacknerve.org_id', true), '')::uuid $$;

CREATE FUNCTION stacknerve.ctx_actor() RETURNS uuid
    LANGUAGE sql STABLE PARALLEL SAFE
    AS $$ SELECT nullif(current_setting('stacknerve.actor_id', true), '')::uuid $$;

-- Organization registry (create/list organizations). Never grants access to tenant rows.
CREATE FUNCTION stacknerve.ctx_platform_registry() RETURNS boolean
    LANGUAGE sql STABLE PARALLEL SAFE
    AS $$ SELECT coalesce(current_setting('stacknerve.platform_registry', true), '') = 'on' $$;

-- PlatformAuditScope: read-only, audit tables only.
CREATE FUNCTION stacknerve.ctx_platform_audit() RETURNS boolean
    LANGUAGE sql STABLE PARALLEL SAFE
    AS $$ SELECT coalesce(current_setting('stacknerve.platform_audit', true), '') = 'on' $$;

-- ---------------------------------------------------------------------------------------
-- Organizations and users
-- ---------------------------------------------------------------------------------------
CREATE TABLE stacknerve.organizations (
    id          uuid        PRIMARY KEY,
    slug        text        NOT NULL,
    name        text        NOT NULL,
    created_at  timestamptz NOT NULL,
    created_by  uuid        NOT NULL,
    CONSTRAINT organizations_slug_format CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
    CONSTRAINT organizations_name_length CHECK (char_length(name) BETWEEN 1 AND 200)
);
CREATE UNIQUE INDEX organizations_slug_key ON stacknerve.organizations (slug);

CREATE TABLE stacknerve.users (
    id                        uuid        PRIMARY KEY,
    organization_id           uuid        REFERENCES stacknerve.organizations (id),
    username                  text        NOT NULL,
    display_name              text        NOT NULL,
    role                      text        NOT NULL,
    status                    text        NOT NULL,
    password_hash             text,
    temp_password_hash        text,
    temp_password_expires_at  timestamptz,
    totp_secret_ciphertext    bytea,
    totp_secret_nonce         bytea,
    totp_key_version          smallint,
    totp_enrolled_at          timestamptz,
    totp_last_step            bigint,
    activated_at              timestamptz,
    created_at                timestamptz NOT NULL,
    created_by                uuid,
    updated_at                timestamptz NOT NULL,
    CONSTRAINT users_role_valid CHECK (role IN ('PLATFORM_SUPER_ADMIN', 'ORGANIZATION_ADMIN', 'DEVELOPER')),
    CONSTRAINT users_status_valid CHECK (status IN ('pending_activation', 'active', 'suspended', 'revoked')),
    CONSTRAINT users_platform_role_has_no_org CHECK ((role = 'PLATFORM_SUPER_ADMIN') = (organization_id IS NULL)),
    CONSTRAINT users_username_format CHECK (username ~ '^[a-z][a-z0-9._-]{2,63}$'),
    CONSTRAINT users_display_name_length CHECK (char_length(display_name) BETWEEN 1 AND 100),
    CONSTRAINT users_temp_password_has_expiry CHECK ((temp_password_hash IS NULL) = (temp_password_expires_at IS NULL)),
    CONSTRAINT users_totp_complete CHECK (
        (totp_secret_ciphertext IS NULL) = (totp_secret_nonce IS NULL)
        AND (totp_secret_ciphertext IS NULL) = (totp_enrolled_at IS NULL)
    ),
    CONSTRAINT users_active_has_credentials CHECK (status <> 'active' OR password_hash IS NOT NULL)
);
-- Login identifier: username, globally unique (no organization field at login).
CREATE UNIQUE INDEX users_username_key ON stacknerve.users (username);
CREATE INDEX users_organization_idx ON stacknerve.users (organization_id, id);
-- Last-active-admin checks and admin counts.
CREATE INDEX users_org_admins_idx ON stacknerve.users (organization_id)
    WHERE role = 'ORGANIZATION_ADMIN' AND status IN ('active', 'pending_activation');

-- Single-row record of the one-time Super Admin bootstrap.
CREATE TABLE stacknerve.platform_bootstrap (
    singleton       boolean     PRIMARY KEY DEFAULT true CHECK (singleton),
    super_admin_id  uuid        NOT NULL REFERENCES stacknerve.users (id),
    completed_at    timestamptz NOT NULL
);

-- ---------------------------------------------------------------------------------------
-- Authentication state
-- ---------------------------------------------------------------------------------------
CREATE TABLE stacknerve.sessions (
    id              uuid        PRIMARY KEY,
    user_id         uuid        NOT NULL REFERENCES stacknerve.users (id),
    organization_id uuid        REFERENCES stacknerve.organizations (id),
    token_hash      bytea       NOT NULL,
    csrf_hash       bytea       NOT NULL,
    source_ip       inet,
    created_at      timestamptz NOT NULL,
    last_seen_at    timestamptz NOT NULL,
    expires_at      timestamptz NOT NULL,
    revoked_at      timestamptz,
    revoke_reason   text,
    CONSTRAINT sessions_token_hash_len CHECK (octet_length(token_hash) = 32),
    CONSTRAINT sessions_revoke_reason_valid CHECK (revoke_reason IS NULL OR revoke_reason IN
        ('logout', 'session_limit', 'expired', 'idle_timeout', 'user_suspended', 'user_revoked',
         'totp_reset', 'revoked_by_user'))
);
CREATE UNIQUE INDEX sessions_token_hash_key ON stacknerve.sessions (token_hash);
CREATE INDEX sessions_user_active_idx ON stacknerve.sessions (user_id, created_at DESC) WHERE revoked_at IS NULL;

-- Short-lived, single-purpose authentication flows (TOTP challenge, onboarding, MFA re-enrollment).
CREATE TABLE stacknerve.auth_flows (
    id                        uuid        PRIMARY KEY,
    user_id                   uuid        NOT NULL REFERENCES stacknerve.users (id),
    organization_id           uuid        REFERENCES stacknerve.organizations (id),
    purpose                   text        NOT NULL,
    token_hash                bytea       NOT NULL,
    source_ip                 inet,
    pending_totp_ciphertext   bytea,
    pending_totp_nonce        bytea,
    pending_recovery_hashes   bytea[],
    totp_verified_step        bigint,
    failed_attempts           integer     NOT NULL DEFAULT 0,
    created_at                timestamptz NOT NULL,
    expires_at                timestamptz NOT NULL,
    consumed_at               timestamptz,
    CONSTRAINT auth_flows_purpose_valid CHECK (purpose IN ('login_mfa', 'onboarding', 'mfa_enrollment'))
);
CREATE UNIQUE INDEX auth_flows_token_hash_key ON stacknerve.auth_flows (token_hash);
CREATE INDEX auth_flows_user_idx ON stacknerve.auth_flows (user_id) WHERE consumed_at IS NULL;

CREATE TABLE stacknerve.recovery_codes (
    user_id         uuid        NOT NULL REFERENCES stacknerve.users (id),
    organization_id uuid        REFERENCES stacknerve.organizations (id),
    code_hash       bytea       NOT NULL,
    created_at      timestamptz NOT NULL,
    used_at         timestamptz,
    PRIMARY KEY (user_id, code_hash)
);

-- Pre-authentication throttling. Keys are SHA-256 hashes ("u:"+username, "ip:"+address),
-- so mistyped usernames (sometimes passwords) are never stored.
CREATE TABLE stacknerve.login_throttle (
    bucket              bytea       PRIMARY KEY,
    window_started_at   timestamptz NOT NULL,
    failures            integer     NOT NULL
);

-- ---------------------------------------------------------------------------------------
-- Authorization
-- ---------------------------------------------------------------------------------------
CREATE TABLE stacknerve.permission_grants (
    id              uuid        PRIMARY KEY,
    organization_id uuid        NOT NULL REFERENCES stacknerve.organizations (id),
    user_id         uuid        NOT NULL REFERENCES stacknerve.users (id),
    bundle          text        NOT NULL,
    scope_type      text        NOT NULL,
    scope_id        uuid        NOT NULL,
    created_at      timestamptz NOT NULL,
    created_by      uuid        NOT NULL REFERENCES stacknerve.users (id),
    CONSTRAINT permission_grants_bundle_valid CHECK (bundle IN
        ('DATABASE_READ', 'DATABASE_WRITE', 'BULK_UPDATE', 'PRODUCTION_WRITE')),
    CONSTRAINT permission_grants_scope_valid CHECK (scope_type IN ('organization', 'project', 'environment', 'connection')),
    CONSTRAINT permission_grants_org_scope_matches CHECK (scope_type <> 'organization' OR scope_id = organization_id)
);
CREATE UNIQUE INDEX permission_grants_unique ON stacknerve.permission_grants (user_id, bundle, scope_type, scope_id);
CREATE INDEX permission_grants_org_user_idx ON stacknerve.permission_grants (organization_id, user_id);

CREATE TABLE stacknerve.user_ip_allowlist (
    organization_id uuid        NOT NULL REFERENCES stacknerve.organizations (id),
    user_id         uuid        NOT NULL REFERENCES stacknerve.users (id),
    network         cidr        NOT NULL,
    created_at      timestamptz NOT NULL,
    created_by      uuid        NOT NULL REFERENCES stacknerve.users (id),
    PRIMARY KEY (user_id, network)
);
CREATE INDEX user_ip_allowlist_org_idx ON stacknerve.user_ip_allowlist (organization_id);

CREATE TABLE stacknerve.idempotency_keys (
    actor_id            uuid        NOT NULL REFERENCES stacknerve.users (id),
    idempotency_key     text        NOT NULL,
    request_fingerprint bytea       NOT NULL,
    resource_id         uuid        NOT NULL,
    created_at          timestamptz NOT NULL,
    PRIMARY KEY (actor_id, idempotency_key)
);

-- ---------------------------------------------------------------------------------------
-- Audit: security and administration events (hash-chained per stream)
-- ---------------------------------------------------------------------------------------
-- One stream per organization; organization-less platform events use the nil UUID stream.
CREATE TABLE stacknerve.audit_stream_heads (
    stream_id   uuid    PRIMARY KEY,
    last_seq    bigint  NOT NULL,
    last_digest bytea   NOT NULL
);
INSERT INTO stacknerve.audit_stream_heads (stream_id, last_seq, last_digest)
VALUES ('00000000-0000-0000-0000-000000000000', 0, '\x0000000000000000000000000000000000000000000000000000000000000000');

CREATE TABLE stacknerve.audit_security_events (
    id              uuid        PRIMARY KEY,
    stream_id       uuid        NOT NULL,
    seq             bigint      NOT NULL,
    organization_id uuid        REFERENCES stacknerve.organizations (id),
    occurred_at     timestamptz NOT NULL,
    action          text        NOT NULL,
    outcome         text        NOT NULL,
    actor_user_id   uuid,
    target_type     text,
    target_id       uuid,
    source_ip       inet,
    request_id      uuid,
    details         jsonb       NOT NULL,
    prev_digest     bytea       NOT NULL,
    digest          bytea       NOT NULL,
    CONSTRAINT audit_security_events_outcome_valid CHECK (outcome IN ('success', 'failure', 'denied')),
    CONSTRAINT audit_security_events_stream_matches_org CHECK (
        stream_id = coalesce(organization_id, '00000000-0000-0000-0000-000000000000')),
    CONSTRAINT audit_security_events_details_bounded CHECK (pg_column_size(details) <= 2048),
    CONSTRAINT audit_security_events_action_length CHECK (char_length(action) <= 64)
);
CREATE UNIQUE INDEX audit_security_events_stream_seq ON stacknerve.audit_security_events (stream_id, seq);
CREATE INDEX audit_security_events_org_time_idx ON stacknerve.audit_security_events (organization_id, occurred_at DESC, id DESC);
CREATE INDEX audit_security_events_time_idx ON stacknerve.audit_security_events (occurred_at DESC, id DESC);

-- ---------------------------------------------------------------------------------------
-- Audit: database activity (higher volume; per-event digest + chained checkpoints, no
-- per-insert lock). Contract only in Phase 2: connectors that emit it arrive later.
-- ---------------------------------------------------------------------------------------
CREATE TABLE stacknerve.audit_database_activity (
    id              uuid        PRIMARY KEY,
    ingest_seq      bigint      GENERATED ALWAYS AS IDENTITY,
    organization_id uuid        NOT NULL REFERENCES stacknerve.organizations (id),
    project_id      uuid,
    environment_id  uuid,
    connection_id   uuid,
    actor_user_id   uuid        NOT NULL,
    category        text        NOT NULL,
    occurred_at     timestamptz NOT NULL,
    recorded_at     timestamptz NOT NULL DEFAULT clock_timestamp(),
    source_ip       inet,
    result          text        NOT NULL,
    duration_ms     integer     NOT NULL,
    affected_rows   bigint,
    request_id      uuid,
    digest          bytea       NOT NULL,
    CONSTRAINT audit_database_activity_category_valid CHECK (category IN (
        'database.schema.viewed', 'database.query.read_executed', 'database.query.write_executed',
        'database.data.updated', 'database.data.bulk_updated', 'database.connection.tested',
        'database.connection.disconnected')),
    CONSTRAINT audit_database_activity_result_valid CHECK (result IN ('success', 'failure', 'denied', 'cancelled')),
    CONSTRAINT audit_database_activity_duration_valid CHECK (duration_ms >= 0),
    CONSTRAINT audit_database_activity_rows_valid CHECK (affected_rows IS NULL OR affected_rows >= 0)
);
CREATE UNIQUE INDEX audit_database_activity_ingest_idx ON stacknerve.audit_database_activity (organization_id, ingest_seq);
CREATE INDEX audit_database_activity_org_time_idx ON stacknerve.audit_database_activity (organization_id, occurred_at DESC, id DESC);
CREATE INDEX audit_database_activity_time_idx ON stacknerve.audit_database_activity (occurred_at DESC, id DESC);

CREATE TABLE stacknerve.audit_activity_checkpoints (
    organization_id     uuid        NOT NULL REFERENCES stacknerve.organizations (id),
    checkpoint_seq      bigint      NOT NULL,
    from_ingest_seq     bigint      NOT NULL,
    to_ingest_seq       bigint      NOT NULL,
    event_count         integer     NOT NULL,
    events_digest       bytea       NOT NULL,
    prev_digest         bytea       NOT NULL,
    digest              bytea       NOT NULL,
    created_at          timestamptz NOT NULL,
    PRIMARY KEY (organization_id, checkpoint_seq)
);

-- ---------------------------------------------------------------------------------------
-- Append-only enforcement (applies to every role, including the owner, unless the owner
-- explicitly disables the trigger: see the local hash-chain limitation in the docs).
-- ---------------------------------------------------------------------------------------
CREATE FUNCTION stacknerve.reject_mutation() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    RAISE EXCEPTION '% on %.% is not permitted: table is append-only', TG_OP, TG_TABLE_SCHEMA, TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER audit_security_events_append_only
    BEFORE UPDATE OR DELETE ON stacknerve.audit_security_events
    FOR EACH ROW EXECUTE FUNCTION stacknerve.reject_mutation();
CREATE TRIGGER audit_security_events_no_truncate
    BEFORE TRUNCATE ON stacknerve.audit_security_events
    FOR EACH STATEMENT EXECUTE FUNCTION stacknerve.reject_mutation();
CREATE TRIGGER audit_database_activity_append_only
    BEFORE UPDATE OR DELETE ON stacknerve.audit_database_activity
    FOR EACH ROW EXECUTE FUNCTION stacknerve.reject_mutation();
CREATE TRIGGER audit_database_activity_no_truncate
    BEFORE TRUNCATE ON stacknerve.audit_database_activity
    FOR EACH STATEMENT EXECUTE FUNCTION stacknerve.reject_mutation();
CREATE TRIGGER audit_activity_checkpoints_append_only
    BEFORE UPDATE OR DELETE ON stacknerve.audit_activity_checkpoints
    FOR EACH ROW EXECUTE FUNCTION stacknerve.reject_mutation();
CREATE TRIGGER audit_activity_checkpoints_no_truncate
    BEFORE TRUNCATE ON stacknerve.audit_activity_checkpoints
    FOR EACH STATEMENT EXECUTE FUNCTION stacknerve.reject_mutation();
-- Identity invariants that no runtime code path may change: the platform role is never
-- granted or removed by an update, and users never move between organizations or rename.
CREATE FUNCTION stacknerve.guard_user_identity() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.organization_id IS DISTINCT FROM OLD.organization_id
       OR NEW.username IS DISTINCT FROM OLD.username
       OR ((NEW.role = 'PLATFORM_SUPER_ADMIN') <> (OLD.role = 'PLATFORM_SUPER_ADMIN')) THEN
        RAISE EXCEPTION 'user identity fields are immutable' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER users_guard_identity
    BEFORE UPDATE ON stacknerve.users
    FOR EACH ROW EXECUTE FUNCTION stacknerve.guard_user_identity();

CREATE TRIGGER platform_bootstrap_append_only
    BEFORE UPDATE OR DELETE ON stacknerve.platform_bootstrap
    FOR EACH ROW EXECUTE FUNCTION stacknerve.reject_mutation();

-- ---------------------------------------------------------------------------------------
-- Row-level security
-- ---------------------------------------------------------------------------------------
-- Bootstrap state: no policies, so the runtime role can neither read nor write it.
ALTER TABLE stacknerve.platform_bootstrap ENABLE ROW LEVEL SECURITY;

ALTER TABLE stacknerve.organizations ENABLE ROW LEVEL SECURITY;
CREATE POLICY organizations_select ON stacknerve.organizations FOR SELECT
    USING (id = stacknerve.ctx_org() OR stacknerve.ctx_platform_registry());
CREATE POLICY organizations_insert ON stacknerve.organizations FOR INSERT
    WITH CHECK (stacknerve.ctx_platform_registry() AND id = stacknerve.ctx_org());
-- Needed for SELECT ... FOR UPDATE (per-organization serialization of admin changes).
CREATE POLICY organizations_update ON stacknerve.organizations FOR UPDATE
    USING (id = stacknerve.ctx_org()) WITH CHECK (id = stacknerve.ctx_org());

ALTER TABLE stacknerve.users ENABLE ROW LEVEL SECURITY;
CREATE POLICY users_select ON stacknerve.users FOR SELECT
    USING (organization_id = stacknerve.ctx_org() OR id = stacknerve.ctx_actor());
-- The runtime role can only create organization members. Platform users (Super Admin) are
-- created exclusively by the owner-run `stacknerve-admin bootstrap-super-admin` command.
CREATE POLICY users_insert ON stacknerve.users FOR INSERT
    WITH CHECK (organization_id = stacknerve.ctx_org() AND organization_id IS NOT NULL);
CREATE POLICY users_update ON stacknerve.users FOR UPDATE
    USING (organization_id = stacknerve.ctx_org() OR id = stacknerve.ctx_actor())
    WITH CHECK (organization_id = stacknerve.ctx_org() OR id = stacknerve.ctx_actor());

ALTER TABLE stacknerve.sessions ENABLE ROW LEVEL SECURITY;
CREATE POLICY sessions_all ON stacknerve.sessions FOR ALL
    USING (user_id = stacknerve.ctx_actor() OR organization_id = stacknerve.ctx_org())
    WITH CHECK (user_id = stacknerve.ctx_actor() OR organization_id = stacknerve.ctx_org());

ALTER TABLE stacknerve.auth_flows ENABLE ROW LEVEL SECURITY;
CREATE POLICY auth_flows_all ON stacknerve.auth_flows FOR ALL
    USING (user_id = stacknerve.ctx_actor() OR organization_id = stacknerve.ctx_org())
    WITH CHECK (user_id = stacknerve.ctx_actor() OR organization_id = stacknerve.ctx_org());

ALTER TABLE stacknerve.recovery_codes ENABLE ROW LEVEL SECURITY;
CREATE POLICY recovery_codes_all ON stacknerve.recovery_codes FOR ALL
    USING (user_id = stacknerve.ctx_actor() OR organization_id = stacknerve.ctx_org())
    WITH CHECK (user_id = stacknerve.ctx_actor() OR organization_id = stacknerve.ctx_org());

ALTER TABLE stacknerve.permission_grants ENABLE ROW LEVEL SECURITY;
CREATE POLICY permission_grants_all ON stacknerve.permission_grants FOR ALL
    USING (organization_id = stacknerve.ctx_org()) WITH CHECK (organization_id = stacknerve.ctx_org());

ALTER TABLE stacknerve.user_ip_allowlist ENABLE ROW LEVEL SECURITY;
CREATE POLICY user_ip_allowlist_all ON stacknerve.user_ip_allowlist FOR ALL
    USING (organization_id = stacknerve.ctx_org()) WITH CHECK (organization_id = stacknerve.ctx_org());

ALTER TABLE stacknerve.idempotency_keys ENABLE ROW LEVEL SECURITY;
CREATE POLICY idempotency_keys_all ON stacknerve.idempotency_keys FOR ALL
    USING (actor_id = stacknerve.ctx_actor()) WITH CHECK (actor_id = stacknerve.ctx_actor());

ALTER TABLE stacknerve.audit_stream_heads ENABLE ROW LEVEL SECURITY;
CREATE POLICY audit_stream_heads_rw ON stacknerve.audit_stream_heads FOR ALL
    USING (stream_id = coalesce(stacknerve.ctx_org(), '00000000-0000-0000-0000-000000000000'))
    WITH CHECK (stream_id = coalesce(stacknerve.ctx_org(), '00000000-0000-0000-0000-000000000000'));
CREATE POLICY audit_stream_heads_platform_read ON stacknerve.audit_stream_heads FOR SELECT
    USING (stacknerve.ctx_platform_audit());

-- Audit tables: INSERT into own stream, SELECT own org or PlatformAuditScope. No UPDATE/DELETE
-- policies exist, so those commands affect zero rows for the runtime role (and triggers reject them).
ALTER TABLE stacknerve.audit_security_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY audit_security_events_insert ON stacknerve.audit_security_events FOR INSERT
    WITH CHECK (organization_id IS NOT DISTINCT FROM stacknerve.ctx_org());
CREATE POLICY audit_security_events_select ON stacknerve.audit_security_events FOR SELECT
    USING (organization_id = stacknerve.ctx_org() OR stacknerve.ctx_platform_audit());

ALTER TABLE stacknerve.audit_database_activity ENABLE ROW LEVEL SECURITY;
CREATE POLICY audit_database_activity_insert ON stacknerve.audit_database_activity FOR INSERT
    WITH CHECK (organization_id = stacknerve.ctx_org());
CREATE POLICY audit_database_activity_select ON stacknerve.audit_database_activity FOR SELECT
    USING (organization_id = stacknerve.ctx_org() OR stacknerve.ctx_platform_audit());

ALTER TABLE stacknerve.audit_activity_checkpoints ENABLE ROW LEVEL SECURITY;
CREATE POLICY audit_activity_checkpoints_insert ON stacknerve.audit_activity_checkpoints FOR INSERT
    WITH CHECK (organization_id = stacknerve.ctx_org());
CREATE POLICY audit_activity_checkpoints_select ON stacknerve.audit_activity_checkpoints FOR SELECT
    USING (organization_id = stacknerve.ctx_org() OR stacknerve.ctx_platform_audit());

-- ---------------------------------------------------------------------------------------
-- Narrow pre-authentication lookups (SECURITY DEFINER, owner bypasses RLS).
-- Each returns identifiers only, for one exact key, so the caller can then open a
-- correctly scoped transaction. They are not a general cross-tenant access path.
-- ---------------------------------------------------------------------------------------
CREATE FUNCTION stacknerve.auth_lookup_user(p_username text)
    RETURNS TABLE (user_id uuid, organization_id uuid)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = stacknerve, pg_temp
    AS $$ SELECT u.id, u.organization_id FROM stacknerve.users u WHERE u.username = p_username $$;

CREATE FUNCTION stacknerve.auth_lookup_session(p_token_hash bytea)
    RETURNS TABLE (session_id uuid, user_id uuid, organization_id uuid)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = stacknerve, pg_temp
    AS $$ SELECT s.id, s.user_id, s.organization_id FROM stacknerve.sessions s WHERE s.token_hash = p_token_hash $$;

CREATE FUNCTION stacknerve.auth_lookup_flow(p_token_hash bytea)
    RETURNS TABLE (flow_id uuid, user_id uuid, organization_id uuid)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = stacknerve, pg_temp
    AS $$ SELECT f.id, f.user_id, f.organization_id FROM stacknerve.auth_flows f WHERE f.token_hash = p_token_hash $$;

-- Aggregated membership counts for the Super Admin organization list (no user rows exposed).
CREATE FUNCTION stacknerve.platform_member_counts(p_org_ids uuid[])
    RETURNS TABLE (organization_id uuid, member_count bigint, active_admin_count bigint)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path = stacknerve, pg_temp
    AS $$
BEGIN
    IF NOT stacknerve.ctx_platform_registry() THEN
        RAISE EXCEPTION 'platform registry scope required' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN QUERY
        SELECT u.organization_id,
               count(*) FILTER (WHERE u.status <> 'revoked'),
               count(*) FILTER (WHERE u.role = 'ORGANIZATION_ADMIN' AND u.status = 'active')
        FROM stacknerve.users u
        WHERE u.organization_id = ANY (p_org_ids)
        GROUP BY u.organization_id;
END
$$;
