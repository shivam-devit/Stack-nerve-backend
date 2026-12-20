-- Phase 3: projects and environments, customer database connections (PostgreSQL first),
-- versioned schema snapshots, configured relationships, accepted drift, and the safe
-- data-operation pipeline.
--
-- Every table is organization-owned and protected by row-level security on ctx_org().
-- Composite foreign keys (id, organization_id) make cross-organization references
-- impossible, and (logical_database_id, endpoint_id) / (credential_profile_id, endpoint_id)
-- keep a connection's database and credentials on the same endpoint.

-- ---------------------------------------------------------------------------------------
-- Projects and environments
-- ---------------------------------------------------------------------------------------
CREATE TABLE stacknerve.projects (
    id              uuid        PRIMARY KEY,
    organization_id uuid        NOT NULL REFERENCES stacknerve.organizations (id),
    slug            text        NOT NULL,
    name            text        NOT NULL,
    created_at      timestamptz NOT NULL,
    created_by      uuid        NOT NULL REFERENCES stacknerve.users (id),
    CONSTRAINT projects_slug_format CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
    CONSTRAINT projects_name_length CHECK (char_length(name) BETWEEN 1 AND 200),
    CONSTRAINT projects_id_org_key UNIQUE (id, organization_id)
);
CREATE UNIQUE INDEX projects_org_slug_key ON stacknerve.projects (organization_id, slug);

CREATE TABLE stacknerve.environments (
    id              uuid        PRIMARY KEY,
    organization_id uuid        NOT NULL,
    project_id      uuid        NOT NULL,
    slug            text        NOT NULL,
    name            text        NOT NULL,
    is_production   boolean     NOT NULL,
    created_at      timestamptz NOT NULL,
    created_by      uuid        NOT NULL REFERENCES stacknerve.users (id),
    CONSTRAINT environments_project_fk FOREIGN KEY (project_id, organization_id)
        REFERENCES stacknerve.projects (id, organization_id),
    CONSTRAINT environments_slug_format CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
    CONSTRAINT environments_name_length CHECK (char_length(name) BETWEEN 1 AND 200),
    CONSTRAINT environments_id_org_key UNIQUE (id, organization_id),
    CONSTRAINT environments_id_project_key UNIQUE (id, project_id)
);
CREATE UNIQUE INDEX environments_project_slug_key ON stacknerve.environments (project_id, slug);
CREATE INDEX environments_org_idx ON stacknerve.environments (organization_id);

-- ---------------------------------------------------------------------------------------
-- Database endpoints, credential profiles (versioned, encrypted), logical databases
-- ---------------------------------------------------------------------------------------
CREATE TABLE stacknerve.database_endpoints (
    id              uuid        PRIMARY KEY,
    organization_id uuid        NOT NULL REFERENCES stacknerve.organizations (id),
    name            text        NOT NULL,
    engine          text        NOT NULL,
    host            text        NOT NULL,
    port            integer     NOT NULL,
    tls_mode        text        NOT NULL,
    created_at      timestamptz NOT NULL,
    created_by      uuid        NOT NULL REFERENCES stacknerve.users (id),
    updated_at      timestamptz NOT NULL,
    CONSTRAINT database_endpoints_engine_valid CHECK (engine IN ('postgresql')),
    CONSTRAINT database_endpoints_port_valid CHECK (port BETWEEN 1 AND 65535),
    CONSTRAINT database_endpoints_host_length CHECK (char_length(host) BETWEEN 1 AND 253),
    CONSTRAINT database_endpoints_name_length CHECK (char_length(name) BETWEEN 1 AND 200),
    CONSTRAINT database_endpoints_tls_valid CHECK (tls_mode IN ('disable', 'prefer', 'require', 'verify-ca', 'verify-full')),
    CONSTRAINT database_endpoints_id_org_key UNIQUE (id, organization_id)
);
CREATE UNIQUE INDEX database_endpoints_org_name_key ON stacknerve.database_endpoints (organization_id, name);

CREATE TABLE stacknerve.credential_profiles (
    id              uuid        PRIMARY KEY,
    organization_id uuid        NOT NULL,
    endpoint_id     uuid        NOT NULL,
    name            text        NOT NULL,
    username        text        NOT NULL,
    current_version integer     NOT NULL,
    created_at      timestamptz NOT NULL,
    created_by      uuid        NOT NULL REFERENCES stacknerve.users (id),
    rotated_at      timestamptz,
    CONSTRAINT credential_profiles_endpoint_fk FOREIGN KEY (endpoint_id, organization_id)
        REFERENCES stacknerve.database_endpoints (id, organization_id),
    CONSTRAINT credential_profiles_name_length CHECK (char_length(name) BETWEEN 1 AND 200),
    CONSTRAINT credential_profiles_username_length CHECK (char_length(username) BETWEEN 1 AND 128),
    CONSTRAINT credential_profiles_version_valid CHECK (current_version >= 1),
    CONSTRAINT credential_profiles_id_org_key UNIQUE (id, organization_id),
    CONSTRAINT credential_profiles_id_endpoint_key UNIQUE (id, endpoint_id)
);
CREATE UNIQUE INDEX credential_profiles_endpoint_name_key ON stacknerve.credential_profiles (endpoint_id, name);

-- One row per credential version; ciphertext is AES-256-GCM bound to (profile, version).
CREATE TABLE stacknerve.credential_versions (
    profile_id      uuid        NOT NULL,
    organization_id uuid        NOT NULL,
    version         integer     NOT NULL,
    ciphertext      bytea       NOT NULL,
    nonce           bytea       NOT NULL,
    key_version     smallint    NOT NULL,
    created_at      timestamptz NOT NULL,
    created_by      uuid        NOT NULL REFERENCES stacknerve.users (id),
    PRIMARY KEY (profile_id, version),
    CONSTRAINT credential_versions_profile_fk FOREIGN KEY (profile_id, organization_id)
        REFERENCES stacknerve.credential_profiles (id, organization_id)
);

CREATE TABLE stacknerve.logical_databases (
    id              uuid        PRIMARY KEY,
    organization_id uuid        NOT NULL,
    endpoint_id     uuid        NOT NULL,
    database_name   text        NOT NULL,
    created_at      timestamptz NOT NULL,
    created_by      uuid        NOT NULL REFERENCES stacknerve.users (id),
    CONSTRAINT logical_databases_endpoint_fk FOREIGN KEY (endpoint_id, organization_id)
        REFERENCES stacknerve.database_endpoints (id, organization_id),
    CONSTRAINT logical_databases_name_length CHECK (char_length(database_name) BETWEEN 1 AND 63),
    CONSTRAINT logical_databases_id_org_key UNIQUE (id, organization_id),
    CONSTRAINT logical_databases_id_endpoint_key UNIQUE (id, endpoint_id)
);
CREATE UNIQUE INDEX logical_databases_endpoint_name_key ON stacknerve.logical_databases (endpoint_id, database_name);

-- ---------------------------------------------------------------------------------------
-- Registered connections: one logical database + one credential profile, assigned to one
-- environment (and therefore one project).
-- ---------------------------------------------------------------------------------------
CREATE TABLE stacknerve.database_connections (
    id                    uuid        PRIMARY KEY,
    organization_id       uuid        NOT NULL,
    project_id            uuid        NOT NULL,
    environment_id        uuid        NOT NULL,
    endpoint_id           uuid        NOT NULL,
    logical_database_id   uuid        NOT NULL,
    credential_profile_id uuid        NOT NULL,
    name                  text        NOT NULL,
    access_mode           text        NOT NULL,
    status                text        NOT NULL,
    created_at            timestamptz NOT NULL,
    created_by            uuid        NOT NULL REFERENCES stacknerve.users (id),
    updated_at            timestamptz NOT NULL,
    CONSTRAINT database_connections_environment_fk FOREIGN KEY (environment_id, organization_id)
        REFERENCES stacknerve.environments (id, organization_id),
    CONSTRAINT database_connections_environment_project_fk FOREIGN KEY (environment_id, project_id)
        REFERENCES stacknerve.environments (id, project_id),
    CONSTRAINT database_connections_endpoint_fk FOREIGN KEY (endpoint_id, organization_id)
        REFERENCES stacknerve.database_endpoints (id, organization_id),
    CONSTRAINT database_connections_database_fk FOREIGN KEY (logical_database_id, endpoint_id)
        REFERENCES stacknerve.logical_databases (id, endpoint_id),
    CONSTRAINT database_connections_profile_fk FOREIGN KEY (credential_profile_id, endpoint_id)
        REFERENCES stacknerve.credential_profiles (id, endpoint_id),
    CONSTRAINT database_connections_name_length CHECK (char_length(name) BETWEEN 1 AND 200),
    CONSTRAINT database_connections_access_valid CHECK (access_mode IN ('read_only', 'read_write')),
    CONSTRAINT database_connections_status_valid CHECK (status IN ('active', 'disabled')),
    CONSTRAINT database_connections_id_org_key UNIQUE (id, organization_id)
);
CREATE UNIQUE INDEX database_connections_env_name_key ON stacknerve.database_connections (environment_id, name);
CREATE INDEX database_connections_org_idx ON stacknerve.database_connections (organization_id, created_at, id);
CREATE INDEX database_connections_profile_idx ON stacknerve.database_connections (credential_profile_id);

-- ---------------------------------------------------------------------------------------
-- Versioned schema snapshots (metadata only, never row data)
-- ---------------------------------------------------------------------------------------
CREATE TABLE stacknerve.schema_snapshots (
    id                 uuid        PRIMARY KEY,
    organization_id    uuid        NOT NULL,
    connection_id      uuid        NOT NULL,
    version            integer     NOT NULL,
    engine             text        NOT NULL,
    engine_version     text        NOT NULL,
    database_name      text        NOT NULL,
    captured_at        timestamptz NOT NULL,
    captured_by        uuid        NOT NULL REFERENCES stacknerve.users (id),
    digest             bytea       NOT NULL,
    object_count       integer     NOT NULL,
    relationship_count integer     NOT NULL,
    truncated          boolean     NOT NULL,
    document           jsonb       NOT NULL,
    CONSTRAINT schema_snapshots_connection_fk FOREIGN KEY (connection_id, organization_id)
        REFERENCES stacknerve.database_connections (id, organization_id),
    CONSTRAINT schema_snapshots_version_valid CHECK (version >= 1)
);
CREATE UNIQUE INDEX schema_snapshots_connection_version_key ON stacknerve.schema_snapshots (connection_id, version DESC);

-- Logical relationships configured by an administrator (or accepted inferences).
CREATE TABLE stacknerve.configured_relationships (
    id                  uuid        PRIMARY KEY,
    organization_id     uuid        NOT NULL,
    connection_id       uuid        NOT NULL,
    from_schema         text        NOT NULL,
    from_table          text        NOT NULL,
    from_columns        text[]      NOT NULL,
    to_schema           text        NOT NULL,
    to_table            text        NOT NULL,
    to_columns          text[]      NOT NULL,
    origin              text        NOT NULL,
    created_at          timestamptz NOT NULL,
    created_by          uuid        NOT NULL REFERENCES stacknerve.users (id),
    CONSTRAINT configured_relationships_connection_fk FOREIGN KEY (connection_id, organization_id)
        REFERENCES stacknerve.database_connections (id, organization_id),
    CONSTRAINT configured_relationships_origin_valid CHECK (origin IN ('configured', 'accepted_inference')),
    CONSTRAINT configured_relationships_columns_valid CHECK (
        cardinality(from_columns) BETWEEN 1 AND 32 AND cardinality(from_columns) = cardinality(to_columns))
);
CREATE UNIQUE INDEX configured_relationships_key ON stacknerve.configured_relationships
    (connection_id, from_schema, from_table, from_columns, to_schema, to_table, to_columns);

-- Reviewed, intentional variations between a baseline and a target connection.
CREATE TABLE stacknerve.schema_drift_acceptances (
    organization_id        uuid        NOT NULL,
    baseline_connection_id uuid        NOT NULL,
    target_connection_id   uuid        NOT NULL,
    difference_key         text        NOT NULL,
    reason                 text        NOT NULL,
    accepted_at            timestamptz NOT NULL,
    accepted_by            uuid        NOT NULL REFERENCES stacknerve.users (id),
    PRIMARY KEY (baseline_connection_id, target_connection_id, difference_key),
    CONSTRAINT schema_drift_acceptances_baseline_fk FOREIGN KEY (baseline_connection_id, organization_id)
        REFERENCES stacknerve.database_connections (id, organization_id),
    CONSTRAINT schema_drift_acceptances_target_fk FOREIGN KEY (target_connection_id, organization_id)
        REFERENCES stacknerve.database_connections (id, organization_id),
    CONSTRAINT schema_drift_acceptances_key_length CHECK (char_length(difference_key) <= 512),
    CONSTRAINT schema_drift_acceptances_reason_length CHECK (char_length(reason) BETWEEN 1 AND 500)
);

-- ---------------------------------------------------------------------------------------
-- Safe data operations: Inspect -> Validate -> Preview -> Approve -> Execute -> Verify -> Audit
-- The change specification (filter and new values) is encrypted; audit never sees it.
-- ---------------------------------------------------------------------------------------
CREATE TABLE stacknerve.data_operations (
    id               uuid        PRIMARY KEY,
    organization_id  uuid        NOT NULL REFERENCES stacknerve.organizations (id),
    kind             text        NOT NULL,
    status           text        NOT NULL,
    schema_name      text        NOT NULL,
    table_name       text        NOT NULL,
    changed_columns  text[]      NOT NULL,
    spec_ciphertext  bytea       NOT NULL,
    spec_nonce       bytea       NOT NULL,
    spec_key_version smallint    NOT NULL,
    preview_digest   bytea       NOT NULL,
    primary_key_change boolean   NOT NULL,
    created_at       timestamptz NOT NULL,
    created_by       uuid        NOT NULL REFERENCES stacknerve.users (id),
    expires_at       timestamptz NOT NULL,
    approved_at      timestamptz,
    approved_by      uuid        REFERENCES stacknerve.users (id),
    executed_at      timestamptz,
    completed_at     timestamptz,
    CONSTRAINT data_operations_kind_valid CHECK (kind IN ('record_update', 'bulk_update')),
    CONSTRAINT data_operations_status_valid CHECK (status IN
        ('previewed', 'approved', 'executing', 'completed', 'partially_completed', 'failed', 'needs_reconciliation')),
    CONSTRAINT data_operations_id_org_key UNIQUE (id, organization_id)
);
CREATE INDEX data_operations_org_time_idx ON stacknerve.data_operations (organization_id, created_at DESC, id DESC);

CREATE TABLE stacknerve.data_operation_targets (
    operation_id     uuid        NOT NULL,
    organization_id  uuid        NOT NULL,
    connection_id    uuid        NOT NULL,
    project_id       uuid        NOT NULL,
    environment_id   uuid        NOT NULL,
    target_key       bytea       NOT NULL,
    status           text        NOT NULL,
    blocked_reason   text,
    table_digest     bytea,
    expected_rows    bigint,
    affected_rows    bigint,
    error_code       text,
    attempts         integer     NOT NULL DEFAULT 0,
    started_at       timestamptz,
    finished_at      timestamptz,
    PRIMARY KEY (operation_id, connection_id),
    CONSTRAINT data_operation_targets_operation_fk FOREIGN KEY (operation_id, organization_id)
        REFERENCES stacknerve.data_operations (id, organization_id),
    CONSTRAINT data_operation_targets_connection_fk FOREIGN KEY (connection_id, organization_id)
        REFERENCES stacknerve.database_connections (id, organization_id),
    CONSTRAINT data_operation_targets_status_valid CHECK (status IN
        ('ready', 'blocked', 'executing', 'succeeded', 'failed', 'not_applied', 'uncertain')),
    CONSTRAINT data_operation_targets_rows_valid CHECK (
        (expected_rows IS NULL OR expected_rows >= 0) AND (affected_rows IS NULL OR affected_rows >= 0))
);
CREATE UNIQUE INDEX data_operation_targets_key ON stacknerve.data_operation_targets (target_key);

-- ---------------------------------------------------------------------------------------
-- Row-level security: every table is confined to the transaction's organization.
-- ---------------------------------------------------------------------------------------
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['projects', 'environments', 'database_endpoints', 'credential_profiles',
                             'credential_versions', 'logical_databases', 'database_connections',
                             'schema_snapshots', 'configured_relationships', 'schema_drift_acceptances',
                             'data_operations', 'data_operation_targets']
    LOOP
        EXECUTE format('ALTER TABLE stacknerve.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY %I ON stacknerve.%I FOR ALL USING (organization_id = stacknerve.ctx_org()) '
            'WITH CHECK (organization_id = stacknerve.ctx_org())', t || '_org', t);
    END LOOP;
END
$$;

-- Credential versions and schema snapshots are history: the runtime role may add, never alter.
DO $$
DECLARE
    grantee_name text;
BEGIN
    FOR grantee_name IN
        SELECT DISTINCT g.grantee
        FROM information_schema.role_table_grants g
        WHERE g.table_schema = 'stacknerve'
          AND g.table_name IN ('credential_versions', 'schema_snapshots')
          AND g.grantee <> current_user
    LOOP
        EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON stacknerve.credential_versions, '
                       'stacknerve.schema_snapshots FROM %I', grantee_name);
    END LOOP;
END
$$;

