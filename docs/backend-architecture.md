# StackNerve Backend Architecture

Status: **Phase 3** (foundation, identity, organization administration, fixed RBAC, audit, PostgreSQL connector, schema intelligence and safe data operations implemented; SQL workbench, AI and monitoring designed, not implemented).
Scope source: StackNerve Phase 1, Phase 2 and Phase 3 briefs. Items marked **APPROVAL REQUIRED** are recommendations, not decisions.

---

## 1. Context and scope

StackNerve is a generic, multi-organization database management platform. PCI/PRTS is the first
customer, not the only one. The first product release is **Database Operations**.

| In scope (product, phased) | Future, architecture must accommodate only |
|---|---|
| Organizations → projects → environments → registered database connections | DB load/performance dashboards |
| PostgreSQL connector first; capability-based connectors later | API-to-DB performance attribution |
| Admin-provisioned users, user-set password, TOTP (RFC 6238), 120-min max session | Application request/response logging, log ingestion |
| Org / project / environment / database-scoped RBAC | Distributed tracing, infra agents, Kubernetes monitoring |
| Encrypted credential storage and rotation; pool management | Advanced observability |
| Schema + PK/FK relationship exploration | |
| Multiple SQL workspaces/tabs; controlled updates and bulk operations | |
| AI-assisted SQL suggestions with human approval | |
| Database operation audit history | |

Two kinds of database are always kept distinct:

* **Platform database**: StackNerve's own metadata (orgs, users, RBAC, encrypted credentials, audit).
  One per deployment. Accessed through `sn_app` (runtime) and `sn_migrator` (DDL) roles.
* **Target (customer) databases**: registered by users, reached only through the connector subsystem,
  with per-connection credentials. Never shares pools, roles or code paths with the platform database.

---

## 2. Architectural style: modular monolith

One deployable Rust binary (`stacknerve-api`) plus an explicit migration binary (`stacknerve-migrate`).
Modules are separated by responsibility and communicate through Rust APIs (functions, types, traits),
not over the network. Extraction into services is possible later but is not a goal.

```mermaid
flowchart TB
    subgraph api["HTTP layer (axum)"]
        R[Routes / extractors / DTOs] --> MW[Middleware: auth session, request limits, timeouts, panic guard]
    end
    subgraph app["Application layer (use cases)"]
        IAM[identity: users, passwords, TOTP, sessions]
        TEN[tenancy: orgs, projects, environments]
        AUTHZ[authorization: RBAC evaluation]
        CONN[connections: registry, credentials, pools]
        EXP[explorer: schema & relationships]
        WB[workbench: query execution, cancellation]
        DM[data-ops: controlled updates, bulk ops]
        AI[assist: AI SQL suggestions]
        AUD[audit: operation history]
    end
    subgraph domain["Domain (pure types & rules, no I/O)"]
        D[Ids, value objects, policies, state machines]
    end
    subgraph infra["Infrastructure"]
        PDB[(Platform DB: SQLx/Postgres)]
        KMS[Key provider / envelope encryption]
        PGC[PostgreSQL connector]
        LLM[AI provider client]
    end
    api --> app --> domain
    app --> infra
    infra --> domain
```

### 2.1 Module boundaries (target layout; created only when implemented)

| Module | Owns | Must not |
|---|---|---|
| `config`, `telemetry`, `http`, `db`, `error`, `app` | **Phase 1 (implemented)**: bootstrap, config, server, platform pool, diagnostics | contain product logic |
| `identity` | **Phase 2 (implemented)**: credentials, TOTP, recovery codes, auth flows, sessions, throttling, Super Admin bootstrap | evaluate permissions |
| `organizations` | **Phase 2 (implemented)**: organization registry (platform), members, grants (all four scopes since Phase 3), IP allowlists | access target DBs |
| `authorization` | **Phase 2 (implemented)**: fixed roles, permission catalogue, bundles, in-memory evaluation | perform I/O |
| `security`, `net`, `clock` | **Phase 2 (implemented)**: Argon2id, AES-256-GCM secret box, TOTP, tokens; client-IP resolution; time source | contain product rules |
| `projects` | **Phase 3 (implemented)**: projects and environments (production flag) | access target DBs |
| `connections` | **Phase 3 (implemented)**: endpoints, credential profiles and versions, logical databases, connection registry, rotation, target resolution and authorization | expose raw credentials outside the module |
| `connectors` | **Phase 3 (implemented)**: capability contracts, `CapabilitySet`, pool registry with global budget; `postgres` adapter (catalog, records, mutations) | know about orgs/users/RBAC |
| `schema`, `catalog` | **Phase 3 (implemented)**: metadata model, relationship graph, drift; snapshots, cache, tables, graph and drift use cases | run user SQL |
| `data` | **Phase 3 (implemented)**: Record Explorer; previewed, approved, per-target transactional updates and bulk operations | run without audit record |
| `workbench` | workspaces/tabs, query execution, cancellation, result paging | bypass authorization or audit |
| `assist` | AI prompt construction, redaction, suggestion lifecycle | execute SQL itself |
| `audit` | append-only operation history | be skipped by any mutating use case |

### 2.2 Dependency direction and SOLID

* Dependencies point **inward**: `http → application → domain`; `infrastructure → domain`.
  Domain types never import axum, sqlx or provider SDKs.
* Application services depend on **traits only where a real substitution exists**: target-DB connectors
  (several engines), key provider (local key vs KMS), AI provider, clock (TOTP/session tests).
  Platform repositories use concrete SQLx functions; no repository trait per table.
* Single responsibility per module (table above). Open/closed via connector **capability traits**:
  a new engine implements the traits it supports and is not forced to fake the rest
  (interface segregation). Callers ask for a capability, not an engine (dependency inversion).
* Cross-module calls go through each module's public API (`pub` items in `mod.rs`); internals are `pub(crate)` at most.

---

## 3. Tenancy and isolation

Hierarchy: `organization → project → environment → database connection`.

* Every tenant-owned platform table carries `organization_id` (FK). Child tables also carry
  their parent ids so authorization can be checked without extra joins.
* Every organization-owned query includes an explicit `organization_id = $n` taken from the authenticated
  principal (never from the URL or body), so an id from another organization yields `404` (IDOR-safe).
* **Row-level security (implemented, Phase 2).** Every platform transaction is opened through
  `db::begin(pool, DbScope)`, which sets transaction-local settings (`set_config(..., true)`, so pooled
  connections never leak context): `stacknerve.org_id`, `stacknerve.actor_id`,
  `stacknerve.platform_registry`, `stacknerve.platform_audit`. Policies on every tenant table admit only
  rows of that organization (or the actor's own rows). Without context, queries see nothing.
* `DbScope` constructors are the only way to build a scope and there is deliberately **no general
  cross-tenant scope**:
  * `tenant(actor, org)`: normal work inside one organization;
  * `tenant_read_only(actor, org)`: `BEGIN READ ONLY`, used for the Super Admin's view of one organization's users and for organization audit reads;
  * `platform_registry(actor, new_org)`: organization registry (list/create organizations) only;
  * `platform_audit` (built only through `audit::PlatformAuditScope`): read-only, and RLS opens only the audit tables;
  * `anonymous()`: pre-authentication; only narrow `SECURITY DEFINER` lookups by exact key
    (`auth_lookup_user/session/flow`) that return identifiers, never credential data.
* Database guards that hold even for buggy application code: the runtime role cannot create platform
  (Super Admin) users, cannot change a user's organization, username or platform role (trigger
  `guard_user_identity`), and cannot read or write bootstrap state.
* Target databases are isolated per connection: separate pools, separate credentials, never shared across orgs.
* IDs are UUIDv7 (time-ordered, non-guessable enough for URLs; authorization never relies on secrecy of ids).

---

## 4. Identity, sessions, TOTP (implemented in Phase 2)

### 4.1 Roles and accounts

Exactly three roles: `PLATFORM_SUPER_ADMIN` (no organization), `ORGANIZATION_ADMIN` (several per
organization, no Owner role) and `DEVELOPER`. Login identifier: **username only** (globally unique,
`^[a-z][a-z0-9._-]{2,63}$`, lowercased). Account states: `pending_activation → active ⇄ suspended → revoked`
(revoked is terminal).

### 4.2 Super Admin bootstrap

No HTTP endpoint exists. The local operator runs `stacknerve-admin bootstrap-super-admin` with the
**migration (owner) role**. It creates the Super Admin as `pending_activation` with a random temporary
password (printed once, Argon2id hash stored) and inserts the singleton `platform_bootstrap` row, so the
command refuses to run again. `--reissue` only replaces the temporary password while the Super Admin has
never been activated. Activation follows the normal onboarding flow (TOTP and then a permanent password). The runtime
role cannot read or write `platform_bootstrap` and cannot insert platform users (RLS).

### 4.3 Onboarding and login flows

```mermaid
sequenceDiagram
    participant U as User
    participant API as stacknerve-api
    participant P as Platform DB
    Note over U,P: Onboarding (temporary password from an administrator, shown to them once)
    U->>API: POST /auth/login (username, temporary password)
    API->>P: verify Argon2id; consume temporary password (single use, 24 h TTL)
    API-->>U: next_step=totp_enrollment, flow token (15 min)
    U->>API: POST /auth/enrollment/totp
    API-->>U: otpauth URI, QR (SVG), base32 secret, 10 recovery codes (shown once)
    U->>API: POST /auth/enrollment/totp/verify (code)
    U->>API: POST /auth/enrollment/password (new, confirm)
    API->>P: store password hash + encrypted TOTP secret, status=active (one transaction, audited)
    Note over U,P: Login
    U->>API: POST /auth/login (username, password)
    API-->>U: next_step=totp, flow token (5 min); never a session
    U->>API: POST /auth/login/totp (code or recovery_code)
    API->>P: atomic replay check, create session (cap 3), audit
    API-->>U: Set-Cookie sn_session (HttpOnly) + sn_csrf, csrf_token
```

* **Flow tokens**: 256-bit, hash-only storage, single purpose (`login_mfa`, `onboarding`, `mfa_enrollment`),
  one open flow per user, at most 5 failed codes per flow. No account access exists before MFA enrollment:
  only a completed `login_mfa` flow creates a session.
* **Passwords**: Argon2id m=19 MiB, t=2, p=1 (OWASP minimum; benchmark on deployment hardware), bounded
  concurrent hashing (semaphore) on the blocking pool; a dummy hash is verified for unknown or inactive
  accounts so timing does not reveal them. Policy: 12–128 characters, must not contain the username,
  confirmation must match. Administrators never see permanent passwords.
* **TOTP**: RFC 6238 (HMAC-SHA1, 6 digits, 30 s, ±1 step), Google Authenticator compatible (verified against
  the RFC vectors and an independent implementation). Secret encrypted at rest with AES-256-GCM
  (`SECRETS_ENCRYPTION_KEY`, AAD binds it to the user id, key version stored). Replay protection: a
  conditional `UPDATE … SET totp_last_step = $step WHERE totp_last_step < $step` accepts each time step at
  most once, even under concurrency.
* **Recovery**: 10 one-time recovery codes (50-bit, stored as user-bound SHA-256) and an audited
  administrator TOTP reset (clears factor and codes, revokes sessions; the next login re-enrolls).
* **Throttling** (platform DB, atomic upserts, works across instances): 10 failures per username and 100 per
  source address per 15 minutes. Bucket keys are hashes; attempted usernames are not stored.
* **Generic errors**: every credential failure is `401 invalid_credentials`, including unknown user, wrong
  password, expired or used temporary password, inactive account and a login from an address that is not allowed.

### 4.4 Sessions

* 256-bit random token in an HttpOnly, `SameSite=Strict` cookie (`Secure` and the `__Host-` prefix outside
  `APP_ENV=local`); only its SHA-256 is stored. CSRF: a second random token returned at login (body and
  readable cookie). Every POST/PUT/DELETE must echo it in `X-CSRF-Token`, compared in constant time with
  the hash stored on the session.
* **120 minutes absolute** from successful password and TOTP, and **30 minutes idle**. Both are checked by the server on
  every request in one conditional `UPDATE`. The response carries authoritative `expires_at` and `idle_expires_at`.
* **At most 3 concurrent sessions**: creating a session locks the user row and revokes all but the newest
  three (`session_limit`, audited).
* Immediate revocation: logout, own-session revoke, suspension, revocation and TOTP reset.
* Per request: one narrow lookup plus **one statement** that touches the session and returns the user status,
  IP allowlist and all grants (no per-permission queries; verified by a query-count test).

### 4.5 Source IP and allowlists

The TCP peer address is authoritative. `X-Forwarded-For` is used only when the peer is in `TRUSTED_PROXIES`
(right-most untrusted hop); other forwarded headers are ignored. Per-user allowlists (≤ 32 IPs/CIDRs;
empty = unrestricted) are enforced at login, at every TOTP/enrollment step and on every authenticated
request (`403 ip_not_allowed`). An administrator cannot save an allowlist that excludes its own current address.

---

## 5. Authorization (implemented in Phase 2)

* **Fixed permission catalogue** (16 permissions, a `u32` bitset): `organization.users.read`,
  `organization.users.manage`, `organization.admin.promote`, `organization.permissions.manage`,
  `connection.read`, `connection.manage`, `schema.read`, `query.execute.read`, `query.execute.write`,
  `data.update`, `data.bulk_update`, `production.write`, `audit.read`, `platform.organization.create`,
  `platform.organization.read`, `platform.audit.read_all`. No custom roles or permission builder.
* Role permissions:

| Role | Permissions |
|---|---|
| PLATFORM_SUPER_ADMIN | `platform.organization.create`, `platform.organization.read`, `platform.audit.read_all`, and nothing inside any organization, except reissuing the temporary password of a never-activated initial Organization Admin while the organization has no active admin (A-27) |
| ORGANIZATION_ADMIN | `organization.users.read/manage`, `organization.admin.promote`, `organization.permissions.manage`, `connection.read/manage`, `audit.read` (own organization) |
| DEVELOPER | none by default; capabilities come only from bundles |

* **Developer bundles** (several per developer): `DATABASE_READ` (connection.read, schema.read,
  query.execute.read), `DATABASE_WRITE` (adds query.execute.write, data.update), `BULK_UPDATE`
  (data.bulk_update), `PRODUCTION_WRITE` (production.write).
* **Scopes**: organization, project, environment, connection. Effective permissions at a resource are the
  union of the role's permissions and grants at the resource's exact ancestors (`HashMap<Scope, PermissionSet>`).
  Scopes are identified by UUID, so a grant on one project never matches a sibling. Any organization other
  than the principal's own yields the empty set.
* **Production writes**: write permissions on a resource marked production additionally require `production.write`.
* Until projects, environments and connections exist, grants are accepted at organization scope only
  (`422 scope_not_available` otherwise).
* Authorization is enforced inside the use cases (`organizations::*`, `audit::*Scope`), not only in routes.
  The frontend's visibility rules are never a security boundary.
* Organization Admins cannot grant `PLATFORM_SUPER_ADMIN` (not assignable; also blocked by a database trigger).
  The **last active Organization Admin** cannot be suspended or revoked. Admin changes lock the organization row,
  so concurrent requests cannot both remove an admin (tested).

---

## 6. Connector architecture (implemented in Phase 3: PostgreSQL)

### 6.0 Connection model

```mermaid
erDiagram
    ORGANIZATION ||--o{ PROJECT : has
    PROJECT ||--o{ ENVIRONMENT : has
    ORGANIZATION ||--o{ DATABASE_ENDPOINT : registers
    DATABASE_ENDPOINT ||--o{ CREDENTIAL_PROFILE : "authenticates with"
    CREDENTIAL_PROFILE ||--|{ CREDENTIAL_VERSION : "rotates through"
    DATABASE_ENDPOINT ||--o{ LOGICAL_DATABASE : hosts
    ENVIRONMENT ||--o{ DATABASE_CONNECTION : "assigned to"
    LOGICAL_DATABASE ||--o{ DATABASE_CONNECTION : targets
    CREDENTIAL_PROFILE ||--o{ DATABASE_CONNECTION : "used by"
    DATABASE_CONNECTION ||--o{ SCHEMA_SNAPSHOT : "versioned metadata"
```

* **Database Endpoint**: engine, host, port and TLS mode. **Credential Profile**: a username plus
  append-only, encrypted **credential versions**. **Logical Database**: one database name on an endpoint.
  **Registered Database Connection**: environment assignment, logical database, credential profile and
  access mode (`read_only` or `read_write`), with status `active` or `disabled`.
* One endpoint may host many logical databases and many credential profiles; a profile can be reused
  by several connections; each environment can use its own profile. Composite foreign keys force every
  connection's environment, logical database and profile into the same organization, and the logical
  database and profile onto the same endpoint.
* Every connection is permissioned (grant scope `connection`), audited (activity events carry project,
  environment and connection) and pooled independently.

### 6.1 Capability-based connectors

`src/connectors/mod.rs` defines the engine-neutral contracts, and `src/connectors/postgres/` the
PostgreSQL adapter. Each engine advertises a `CapabilitySet` (a `u16` bitset):

| Capability | PostgreSQL | Notes |
|---|---|---|
| connection_test, database_discovery, schema_discovery, relationship_discovery | yes | traits `ConnectionTester`, `DatabaseDiscovery`, `SchemaDiscovery` |
| record_browse, data_modification, transactions | yes | keyset paging; one transaction per target |
| query_execution, cancellation | no | SQL workbench, not in Phase 3 scope |
| monitoring | no | Phase 4/5 |

* Use cases call `require_capability` before using a feature, so an engine without it gets
  `409 capability_not_supported` and never a partial implementation.
* The relational schema model (`schema::model`) is one variant of `SnapshotDocument` (tagged `model`).
  A document-database adapter (MongoDB, deferred) adds its own variant, with collections, indexes,
  validators, sampled field profiles and references kept distinct from relational foreign keys. It
  does not have to implement relational keys.
* Engine SQL lives only in the adapter. Identifiers are always quoted (`quote_ident`). Values are bound
  as text parameters and cast server-side to the catalog type (`$n::text::<type>`), and those types
  come from the live catalog, never from request input.

### 6.2 Credentials and encryption

* `KeyProvider` trait (`src/security/keys.rs`) with `seal` and `open`. The local implementation uses
  AES-256-GCM with `CONNECTOR_CREDENTIALS_KEY` from `/.env` and records the key version with each
  ciphertext. The AAD binds the domain, credential profile and version, so ciphertexts cannot be moved
  between rows. A KMS or Vault provider is D-08.
* Plaintext exists only while a connection is being opened, inside `secrecy` types (redacted `Debug`,
  zeroized on drop). The `ConnectTarget` debug output redacts the password, the error mapper drops
  driver messages, and no API returns secrets.
* Rotation verifies the new password against one of the profile's databases first
  (`409 credential_verification_failed`). It then appends version n+1, makes it current, and drains
  every pool built on the old version. Credential versions are append-only (UPDATE and DELETE are
  revoked from non-owner roles).

### 6.3 Pool registry and global budget

* `PoolRegistry` (`src/connectors/pools.rs`) is a `DashMap` keyed by (connection id, credential
  version, settings digest). It is sharded, so there is no global lock.
* `CONNECTOR_POOL_GLOBAL_MAX` permits sit in a `tokio::sync::Semaphore`, and each pool reserves
  `CONNECTOR_POOL_MAX_PER_CONNECTION` of them. When the budget is exhausted, the least recently used pool is
  evicted; if none can be evicted, the request gets `503 connector_capacity_exhausted`.
* Pools are created lazily (connection tests use a one-shot connection) and closed on rotation,
  connection change or shutdown.
* Each customer session sets `application_name=stacknerve-connector`, `statement_timeout`
  (`CONNECTOR_STATEMENT_TIMEOUT_MS`), `lock_timeout=5s` and `idle_in_transaction_session_timeout=15s`.
  Connecting is bounded by `CONNECTOR_CONNECT_TIMEOUT_MS`.

### 6.4 Schema discovery, snapshots and cache

* Discovery runs five set-based `pg_catalog` queries (relations, columns, keys and foreign keys,
  indexes, check and exclusion constraints) in one `REPEATABLE READ READ ONLY` transaction, so the
  catalog view is consistent. There are no per-table queries. Relation ids are bound as an
  `int8[]`, at most 5,000 tables are captured, and `truncated` records anything beyond that.
  Assembling the result uses `HashMap<oid, index>` lookups and runs on the blocking thread pool for
  large catalogs.
* A **versioned snapshot** per connection holds engine and version, logical database, capture time,
  tables, columns and types, PK/unique/FK keys (composite included), indexes, constraints and counts,
  plus a **SHA-256 digest** of the canonical structure. Planner row estimates are excluded from the
  digest, so `ANALYZE` alone never creates a new version. A refresh with an unchanged digest returns
  the existing version (`200`). Refreshes of one connection are serialized with a row lock.
* The **cache** (`SnapshotCache`, `DashMap`, at most 256 entries) holds the parsed schema and its
  relationship graph. On every read a cheap stamp query checks the latest snapshot id plus the count
  and newest timestamp of configured relationships, so a new snapshot or relationship invalidates the
  entry on that same request. There is no TTL guesswork.
* Writes never rely on the cache: preview and execution re-read the live table metadata and compare
  its digest (§6.7).

### 6.5 Relationship graph

* `RelationshipGraph` (`src/schema/graph.rs`) has nodes in a `Vec<TableRef>`, a
  `HashMap<TableRef, usize>` index, an edge list, and outgoing and incoming adjacency lists
  (`Vec<Vec<usize>>`).
* Edges come in three kinds: **verified** (native foreign keys, composite included), **configured**
  (validated against the latest snapshot by an administrator) and **inferred** (from the
  `<name>_id` naming convention, with a confidence of 0.8 when types match and 0.4 otherwise).
  Inference is never used for write safety.
* Traversal is a breadth-first search bounded by depth (≤ 4) and node count (≤ 200), with a
  `HashSet`/visited map. It returns a `truncated` flag and per-node `expandable` flags for lazy
  expansion. Cycles are detected with a three-colour DFS.
* Every traversal and record lookup first authorizes the connection, and lookups cap dependent counts
  at 1,000.

### 6.6 Drift and compatibility

* `drift::compare(baseline, target, accepted)` reports missing or extra tables and columns, type,
  nullability and default changes, PK, unique and FK differences, index differences and constraint
  differences. Each difference has a stable key, a severity (`info`, `warning` or `breaking`) and an
  `accepted` flag. Output is bounded to 1,000 differences; the summary still counts all of them.
* Administrators can **accept** intentional variations (stored per baseline, target and difference
  key, with a reason, and audited). A target is `compatible` when no unaccepted breaking difference
  remains.
* Multi-connection drift (≤ 20 targets) loads snapshots concurrently and compares them in parallel on
  the blocking pool. Customer schemas are never modified.

### 6.7 Record Explorer and the safe update pipeline

**Record Explorer**

* Reads run in `READ ONLY` transactions with keyset pagination on the identity columns: the primary
  key, else a NOT NULL unique key. Tables without one fall back to `ctid` paging, which is
  read-only, and views have no paging.
* Pages are capped at 200 rows and 4 MiB.
* A lookup returns the row, its parents and its capped dependent counts in a single `UNION ALL`
  statement.

**Safe updates**

Every mutation goes through **Inspect → Validate → Preview → Approve → Execute → Verify → Audit**:

```mermaid
sequenceDiagram
    participant U as User
    participant API as StackNerve
    participant P as Platform DB
    participant T as Target DB (per tenant)
    U->>API: preview (record or bulk)
    API->>API: authorize every target (permission, production.write)
    API->>T: live table metadata (read-only), digest == snapshot?
    API->>T: count pending rows (read-only, capped)
    API->>P: operation + encrypted spec + per-target expected rows (status previewed)
    U->>API: approve(preview_digest)
    API->>P: approved (bound to the digest, 15 min validity)
    U->>API: execute (Idempotency-Key)
    API->>P: claim ready/failed targets -> executing (durable intent)
    par bounded concurrency, one transaction per target
        API->>T: BEGIN; re-check table digest; lock+count = expected?; UPDATE; affected = expected?; 0 pending?; COMMIT
    end
    API->>P: per-target results (set-based) + one activity event per target
```

* The *pending* predicate is `conditions AND NOT (assignments already hold)`, so a retry never
  re-applies a change that already landed. For single records, the previewed values of the changed
  columns are added as conditions (**optimistic concurrency**). A concurrent change makes the target
  `not_applied`, never a silent overwrite.
* Statuses:
  * **Target:** `ready`, `blocked`, `executing`, `succeeded`, `failed` (retryable), `not_applied`
    (needs a new preview) or `uncertain` (the commit outcome is unknown).
  * **Operation:** `completed`, `partially_completed`, `failed` or `needs_reconciliation`.
* **Reconciliation** re-counts pending rows read-only. Zero means `succeeded`, the expected count means
  `not_applied`, and anything else needs manual review.
* Succeeded targets are never replayed. There is **no distributed transaction**: every target commits
  or rolls back on its own.
* **Primary-key changes** must be acknowledged explicitly and come with a warning recommending
  immutable technical identifiers. They are blocked while a RESTRICT or NO ACTION dependent row exists;
  ON UPDATE CASCADE dependents are reported as a warning. Bulk updates cannot change identity columns.
* **Bulk updates** need a filter (no unfiltered updates) and accept 1–50 targets and at most
  `max_rows_per_target` rows (default 1,000, maximum 10,000).
* **Blocked targets:** each target is authorized independently and checked against the baseline
  target's column types. It is blocked when the connection is read-only, has no snapshot, has stale
  metadata, has an incompatible schema or matches too many rows.
* Previews and executions run through a `JoinSet` with a `Semaphore` (`CONNECTOR_BULK_CONCURRENCY`).
* **SQL parsing is not a security boundary.** The target role's privileges, application
  authorization and the parameterized statement builder are.

---

## 7. Audit (implemented in Phase 2)

Two event categories, both **append-only** (the runtime role has `INSERT, SELECT` only; `UPDATE`, `DELETE`
and `TRUNCATE` are revoked; triggers additionally reject them for every role, including the owner), with **metadata only**.

**A. Security and administration events** (`audit_security_events`): login success/failure, TOTP enrollment,
verification and reset, session created/expired/revoked, user created/activated/suspended/reinstated/revoked,
organization created, admin promotion, grants and revocations, IP allowlist changes, bootstrap,
temporary-password reissue. Later phases add connection registration and credential rotation (never values).
Each row: stream (organization, or the platform stream for events without one), per-stream `seq`, actor,
action, outcome, target, source IP, request id, time, bounded `details` (typed, non-secret keys; ≤ 12 entries, strings ≤ 128 chars, ≤ 2 KiB enforced by a CHECK),
`prev_digest` and `digest`.

**B. Database activity events** (`audit_database_activity`, contract only in Phase 2, written by later
connector phases): one compact row per **completed operation** with actor, organization, project,
environment, connection, category (`database.schema.viewed`, `database.query.read_executed`,
`database.query.write_executed`, `database.data.updated`, `database.data.bulk_updated`,
`database.connection.tested`, `database.connection.disconnected`), operation type, result, duration,
affected-row count, source IP, request id, time. **Never** SQL text, parameters, results or records; never
one event per row.

**Integrity without a global lock.**
* Security events: an independent SHA-256 hash chain per organization stream. Appending locks only that
  stream's head row (`audit_stream_heads … FOR UPDATE`) inside the business transaction, hashes the canonical
  encoding of each event together with the previous digest, and inserts all events of the transaction
  in one `UNNEST` statement. Different organizations never contend; nothing is recomputed.
* Activity events (higher volume): each insert stores its own canonical digest only (no lock, no chain).
  `stacknerve-admin audit-checkpoint` periodically folds settled events (by ingest sequence, per
  organization under an advisory transaction lock) into chained checkpoints
  (`audit_activity_checkpoints`: ingest range, event count, digest over the event digests, previous checkpoint digest).
* `stacknerve-admin audit-verify` recomputes every chain and checkpoint and reports the first broken link.
* **Limitation**: a local hash chain detects edits by anyone who cannot rewrite the whole chain. A privileged
  database attacker (owner or superuser) can rewrite history and recompute digests. Production integrity
  needs **signed checkpoints anchored outside the database** (e.g. KMS-signed heads exported to WORM
  storage). This is **APPROVAL REQUIRED** (D-16); no blockchain.
* Mutating use cases write their audit events in the **same transaction** as the change, so a change cannot
  commit without its durable audit record.

**Reading.** `audit::OrganizationAuditScope` (ORGANIZATION_ADMIN, own organization; `READ ONLY`
transaction with RLS on that organization) and `audit::PlatformAuditScope` (PLATFORM_SUPER_ADMIN with
`platform.audit.read_all`; read-only; RLS opens the audit tables only, and nothing else becomes visible).
Developers have no audit access by default. Keyset pagination on `(occurred_at, id)` with opaque cursors,
time-range and action/outcome/category filters, indexes per stream and per organization/time, page ≤ 100.
Each event carries display labels `actor_username` and `organization_slug` (A-26), resolved for the whole page
in **one** call to the `SECURITY DEFINER` function `audit_labels(user_ids, org_ids)`. Usernames and slugs are
immutable, so the label is the value at event time. The function returns labels only (never other columns),
only under an audit scope: the platform scope sees every label; an organization scope sees its own members,
platform staff and its own slug. Anything else is refused.

**Retention**: not defined; must be configured per decision D-11 (no default is invented).

---

## 8. AI assistance boundary

* `assist` produces **suggestions only**. Suggested SQL enters the normal workbench path and requires the
  user to review and execute it with their own permissions; never auto-executed.
* Data sent to the provider by default: schema metadata (names, types, relationships) and the user prompt.
  **No row data, no credentials**. Sending sample data requires explicit per-org opt-in.
* Provider is behind a trait (`SuggestionProvider`) with org-level enable/disable and audit of each request.
* Provider choice / hosting / data-residency: **APPROVAL REQUIRED** (D-12).

---

## 9. Future performance monitoring and observability (design boundary only)

* Will be a separate module (`monitoring`) consuming the `PerformanceMetrics` capability
  (`pg_stat_statements`, `pg_stat_activity`) on a **separate, low-budget pool** so monitoring can never
  starve interactive work.
* Time-series storage and application log ingestion are out of scope; the likely approach is a dedicated store
  (not the platform OLTP database). Decided in the future phase.
* Phase 1 diagnostics (`tracing`) are internal process logs only. They are not product observability.

---

## 10. Error handling and API conventions

* Internal errors: per-module `thiserror` enums; `?` propagation; no `unwrap/expect` outside tests
  (enforced by Clippy lints in `Cargo.toml`).
* HTTP errors: RFC 9457 `application/problem+json` with stable `code`. Internal details are logged, never returned.
  Panics in handlers are caught, logged and mapped to 500.
* REST + JSON, resource paths scoped by hierarchy (`/orgs/{org_id}/projects/{project_id}/…`), cursor pagination,
  `Idempotency-Key` (required, 8–128 chars) on sensitive creations: organizations, members, grants. Product API under `/api/v1` (D-13, adopted in Phase 2). Request-body validation errors return `422` with field `errors`; unknown query parameters are rejected.
* Contract: `api/openapi.yaml` is canonical and updated in the same change as the endpoint.
* Every request bounded: 30 s request timeout, 64 KiB body limit (raised per-route when needed); `Cache-Control: no-store` on every `/api/v1` response.

---

## 11. Security model and threat summary

| Threat | Control |
|---|---|
| Cross-tenant data access / IDOR | org id from the session in every query (404 across organizations); RLS with transaction-local context; no general cross-tenant scope; per-connection pools (future) |
| Credential theft from platform DB | envelope encryption, KEK outside DB, secrets never logged/returned |
| Session theft / fixation / CSRF | new random 256-bit token only after password + TOTP (never reused from the client), hash-only storage, HttpOnly + SameSite=Strict (+ Secure, `__Host-` outside local), CSRF header token, 120-min absolute + 30-min idle, 3-session cap, immediate revocation |
| Brute force / enumeration / replay | Argon2id, per-username and per-IP throttling, generic 401s with dummy-hash timing, 5 attempts per flow, TOTP step replay protection, one-time recovery codes, single-use temporary passwords |
| Destructive SQL by mistake | read-only default, preview + approval + row-count guard, audit with before-images |
| Privilege escalation in StackNerve | fixed roles + bundles evaluated in use cases; Super Admin not assignable (application + trigger); last-admin guard; Super Admin has no permission inside organizations; least-privileged `sn_app` (no DDL, no audit UPDATE/DELETE, no bootstrap table) |
| Audit tampering | append-only privileges + triggers, per-stream hash chains, checkpoints, `audit-verify`; external anchoring for production (D-16) |
| Source-IP spoofing | TCP peer address only; forwarded headers only from `TRUSTED_PROXIES` |
| Migration tampering | migration history in `stacknerve_migrations`, not readable by runtime role |
| Prompt/data leakage to AI | metadata-only default, opt-in for data, audit of AI requests |
| SQL injection into platform DB | parameterized SQLx queries only; identifiers validated at config load |
| DoS / resource exhaustion | bounded pools, global connection budget, timeouts, row/byte caps, body limits |
| Exposure of local services | local API must bind loopback (enforced in config validation) |
| Insecure DB transport | `staging`/`production` require `verify-ca`/`verify-full` (enforced in config validation) |

---

## 12. Configuration

* Exactly one dotenv file: `/.env` (git-ignored). Real environment variables override it
  (production supplies env vars from a secret manager; no file needed).
* Typed `Config` validated at startup; **all** problems reported together; process exits non-zero on failure.
* Each binary loads only its own database secret (`ConfigProfile::Api` → runtime role;
  `ConfigProfile::Migrator` → migration role).
* No secrets in code, Cargo files or logs. `SecretString` redacts `Debug`.
* Phase 2 adds (API profile only): `SECRETS_ENCRYPTION_KEY` (base64, 32 bytes; required; encrypts TOTP
  secrets; production will move to the key provider of D-08) and `TRUSTED_PROXIES` (IPs/CIDRs, default empty).
  Tests use `DATABASE_TEST_NAME` from the same `/.env` (a separate local database, so tests never touch
  development data). Session cookies are `Secure` with the `__Host-` prefix whenever `APP_ENV` is not `local`.
* Variable reference: see README "Environment variables".

---

## 13. Testing strategy

| Level | What | Status |
|---|---|---|
| Unit | config, pool options, error mapping, permission evaluation, TOTP (RFC 6238 vectors), Argon2id, secret box, tokens, IP resolution, cursors, input validation | implemented (49) |
| HTTP | router via `tower::ServiceExt::oneshot`, graceful shutdown over real TCP | implemented |
| Platform DB integration | connectivity, migration idempotency, least privilege, auth failure classification | implemented (5), `#[ignore]` (needs local DB) |
| Phase 2 integration (`tests/phase2.rs`) | full HTTP flows against the test database with a manual clock: bootstrap, login, TOTP replay, temporary credentials, session limits and expiry, IP allowlists, isolation, admin lifecycle, grants, audit authorization/redaction/tamper detection/pagination, query-count regression, audit write benchmark | implemented (17), `#[ignore]` (needs local DB) |
| Target-DB connector integration | PostgreSQL adapter against disposable databases | future |
| Security tests | tenant isolation, authorization matrix, secret redaction | Phase 2: in `tests/phase2.rs`; later features add their own |
| Performance | statement counts per request independent of data size; audit write throughput benchmark | Phase 2: implemented; later: query paging, schema discovery |

Tests never require another dotenv file; DB tests read the same `/.env`.

---

## 14. Local development and deployment

* Local: native Rust toolchain + existing local PostgreSQL. Docker is not required.
* Platform DB layout (created by `db/bootstrap/local-bootstrap.sql`):
  * roles `sn_migrator` (owns the schemas, no superuser) and `sn_app` (CONNECT + DML via default privileges);
  * database created owned by `sn_migrator`; locally the pre-existing `stack_nerve_development` stays owned by `postgres` (user decision), with `CONNECT` granted to both roles;
  * schema `stacknerve` (platform tables), schema `stacknerve_migrations` (sqlx history, migrator only);
  * `search_path = stacknerve` for both roles.
* Migrations are explicit: `stacknerve-migrate`. The API never migrates on startup.
* Deployment target (container + orchestrator, managed PostgreSQL): **APPROVAL REQUIRED** (D-14).
  The binary is already probe-ready (`/health/live`, `/health/ready`), handles SIGTERM/Ctrl+C gracefully,
  and is configured purely by environment variables.

---

## 15. Implementation map (Phases 1–3)

| Responsibility | File |
|---|---|
| Bootstrap wiring | `src/app.rs`, `src/bin/stacknerve-api.rs`, `src/bin/stacknerve-migrate.rs` |
| Configuration | `src/config.rs` |
| HTTP server, middleware, extractors | `src/http/mod.rs`, `src/http/health.rs`, `src/http/extract.rs` |
| HTTP: authentication, administration, audit | `src/http/auth.rs`, `src/http/admin.rs` |
| Identity (login, enrollment, sessions, throttling, bootstrap) | `src/identity/` |
| Organizations (registry, members, grants, allowlists, idempotency) | `src/organizations/` |
| Roles, permissions, bundles, evaluation | `src/authorization.rs` |
| Audit (chain, activity, checkpoints, reads) | `src/audit/` |
| Cryptography (Argon2id, AES-GCM, TOTP, tokens) | `src/security/` |
| Client IP, clock | `src/net.rs`, `src/clock.rs` |
| Operator CLI (bootstrap, audit verify/checkpoint) | `src/bin/stacknerve-admin.rs` |
| Application state | `src/state.rs` |
| Platform database, RLS scopes | `src/db.rs`, `migrations/`, `build.rs`, `sqlx.toml`, `db/bootstrap/local-bootstrap.sql` |
| Errors | `src/error.rs` |
| Diagnostics | `src/telemetry.rs`, `src/shutdown.rs` |
| API contract | `api/openapi.yaml` |
| Projects and environments | `src/projects.rs` |
| Endpoints, credential profiles, logical databases, connections, resolution and authorization | `src/connections/` |
| Connector contracts, capabilities, pool registry; PostgreSQL adapter (catalog, records, mutations) | `src/connectors/`, `src/connectors/postgres/` |
| Key provider (credential and operation-spec encryption) | `src/security/keys.rs` |
| Schema model, relationship graph, drift | `src/schema/` |
| Snapshots, cache, tables, graph, drift and relationship use cases | `src/catalog/` |
| Record Explorer and safe data operations | `src/data/` |
| HTTP: Phase 3 handlers | `src/http/connectors.rs` |
| Customer test fixtures (synthetic) | `db/fixtures/` |

---

## 16. Architecture decision register

### Approved (from the Phase 1 brief)

| ID | Decision |
|---|---|
| A-01 | Rust stable, Axum, Tokio, SQLx (PostgreSQL), Serde, thiserror, tracing, SQLx migrations, OpenAPI |
| A-02 | Modular monolith |
| A-03 | Multi-organization; org → project → environment → database connection |
| A-04 | PostgreSQL first; capability-based connector architecture for future engines |
| A-05 | Admin-provisioned users; user-set password; TOTP (Google Authenticator compatible) |
| A-06 | Session maximum lifetime 120 minutes |
| A-07 | RBAC scoped to org, project, environment, database |
| A-08 | AI suggestions require human approval |
| A-09 | Single `/.env` file; no other dotenv variants |
| A-10 | Separate least-privileged runtime and migration roles; explicit migrations only |
| A-11 | Platform database separate from all customer databases |
| A-12 | Phase 1 endpoints: `/health/live`, `/health/ready` only |

### Approved (from the Phase 2 brief)

| ID | Decision |
|---|---|
| A-13 | Exactly three roles: PLATFORM_SUPER_ADMIN, ORGANIZATION_ADMIN (multiple; no Owner), DEVELOPER (supersedes the D-06 recommendation) |
| A-14 | Fixed permission catalogue and predefined bundles, several bundles per developer; no custom roles or permission builder (resolves D-06) |
| A-15 | Grant scopes: organization, project, environment, database connection, with no sibling leakage |
| A-16 | Username-only login; password then TOTP; Argon2id with OWASP minimum parameters (resolves D-01) |
| A-17 | Server-side sessions in HttpOnly SameSite cookies with CSRF protection (resolves D-02) |
| A-18 | 120 min absolute, 30 min idle, max 3 sessions; a 4th revokes the oldest (resolves D-03, D-04) |
| A-19 | One-time recovery codes plus audited administrator TOTP reset (resolves D-05) |
| A-20 | PostgreSQL RLS as an additional isolation layer; dedicated `PlatformAuditScope`; no general cross-tenant access (resolves D-07) |
| A-21 | No email delivery: random temporary password shown once to the creating administrator; single-use, time-limited |
| A-22 | Super Admin bootstrap only via a local command; no registration endpoint |
| A-23 | Per-user IP allowlists; forwarded headers only from trusted proxies |
| A-24 | Two audit categories (security/admin, database activity), metadata only, append-only, per-organization hash chains, cursor pagination; retention not invented |
| A-25 | Product API under `/api/v1`, RFC 9457 errors, cursor pagination, idempotency for sensitive mutations (resolves D-13) |
| A-26 | Audit responses include `actor_username` and `organization_slug` display labels, resolved per page (approved 2026-12-20) |
| A-27 | Super Admin may reissue the temporary password of a never-activated initial Organization Admin, only while the organization has no active Organization Admin; audited in the organization's stream (approved 2026-12-20) |

### Implementation decisions taken in Phase 1 (within approved scope; reversible)

| ID | Decision | Rationale |
|---|---|---|
| I-01 | Discrete `DATABASE_*` variables instead of `DATABASE_URL` | each process holds only its own secret; no URL-encoding pitfalls with passwords |
| I-02 | API starts even if DB is down; readiness returns 503 | liveness/readiness semantics; recovers without restart |
| I-03 | Migration history in schema `stacknerve_migrations` (`sqlx.toml`) | runtime role cannot read/alter migration state |
| I-04 | RFC 9457 problem details for errors | standard, machine-readable |
| I-05 | TLS backend: rustls + ring with webpki roots; `DATABASE_SSL_ROOT_CERT` for private CAs | pure-Rust TLS, no OpenSSL dependency |
| I-06 | `staging`/`production` must use `verify-ca`/`verify-full`; `local` must bind loopback | secure by default |
| I-07 | Local dev uses existing native PostgreSQL; Docker not required | avoids a second server (per brief) |
| I-08 | Local database `stack_nerve_development` (user's existing, empty DB), ownership left with `postgres`; pre-existing roles `sn_app`/`sn_migrator` reused with reset passwords | brief mentioned `stacknerve_dev`; user directed the existing database and approved both choices |

### Implementation decisions taken in Phase 2 (within approved scope; reversible)

| ID | Decision | Rationale |
|---|---|---|
| I-09 | Temporary passwords: 20 characters from a 56-symbol unambiguous alphabet (~116 bits), valid 24 h, consumed on first successful use | long enough to type, short enough to limit exposure; the TTL is a constant, easy to change |
| I-10 | Flow tokens: login 5 min, onboarding/MFA enrollment 15 min, 5 failed codes per flow | bounds online guessing of 6-digit codes per flow (throttling bounds it across flows) |
| I-11 | Throttling: 10 failures / username, 100 / source IP, per 15 min, stored in PostgreSQL | shared across API instances without new infrastructure |
| I-12 | Password policy: 12–128 characters, must not contain the username; no composition rules | NIST SP 800-63B guidance; breached-password screening can be added later |
| I-13 | TOTP secrets encrypted with AES-256-GCM using `SECRETS_ENCRYPTION_KEY` from `/.env`, key version stored | KMS integration is D-08; rotation path exists via the key version |
| I-14 | ~~Until projects/environments/connections exist, grants are accepted only at organization scope~~ Superseded in Phase 3: project, environment and connection scopes are accepted when the resource exists in the caller's organization | the evaluator supports all scopes; refusing ids that cannot be validated avoids dangling grants |
| I-15 | Organization identifier: unique `slug` (2–63 chars, lowercase letters, digits, hyphens) in addition to the UUID | human-readable, stable identifier for administrators |
| I-16 | Idempotency: `Idempotency-Key` required on organization, member and grant creation; a replay returns `409` with the original `resource_id`, never the one-time password again | temporary credentials must be shown exactly once |
| I-17 | Database activity checkpoints run from `stacknerve-admin audit-checkpoint` (no background scheduler yet) | no scheduler infrastructure in local development; the API needs no extra task |
| I-18 | Integration tests use a separate local database (`DATABASE_TEST_NAME`, `stack_nerve_test`) created by the same bootstrap script | tests create organizations/users and must not pollute development data |

### Approved (from the Phase 3 brief and session decisions)

| ID | Decision |
|---|---|
| A-28 | Connection model: Database Endpoint, Credential Profile (versioned), Logical Database, Registered Connection, Environment Assignment, Connection Pool |
| A-29 | Capability-based connectors; engines implement only what they support; document databases are not forced into relational keys |
| A-30 | PostgreSQL only in Phase 3; the MongoDB connector is deferred (user decision 2026-12-20: no MongoDB test server) and the snapshot document model leaves room for it |
| A-31 | Credentials encrypted at rest behind a `KeyProvider`; never returned or logged; rotation drains affected pools |
| A-32 | Versioned schema snapshots with a digest; cached with explicit invalidation; writes verify live metadata |
| A-33 | Mutations follow Inspect → Validate → Preview → Approve → Execute → Verify → Audit; no distributed transaction across databases; no blind replay of succeeded targets |
| A-34 | Database audit stores compact metadata only: no SQL text, parameters, result rows or record values (resolves D-10) |

### Implementation decisions taken in Phase 3 (within approved scope; reversible)

| ID | Decision | Rationale |
|---|---|---|
| I-19 | Organization Admins hold `connection.read`/`connection.manage` from the role but no schema/data permissions; they grant themselves bundles explicitly (audited) | keeps the approved fixed role catalogue unchanged and makes data access an explicit, audited decision (see D-19) |
| I-20 | Global customer-connection budget (default 32) with per-pool reservation (default 4) and LRU eviction of idle pools; `503 connector_capacity_exhausted` when exhausted | bounds total sockets regardless of how many connections are registered |
| I-21 | Snapshot digest excludes planner estimates; unchanged refresh returns the existing version | `ANALYZE` must not create versions or block writes |
| I-22 | Snapshots capture at most 5,000 tables per connection (`truncated` flag) | bounded memory and response sizes; raise when a real catalog needs it |
| I-23 | Previews are valid 15 minutes; approval must echo the preview digest; any participant with write permission on every target may approve, including the creator (see D-09) | binds approval to exactly what was previewed |
| I-24 | Change specifications (they contain customer values) are encrypted at rest with the key provider; operation views never echo values | records only counts and statuses in the platform |
| I-25 | Bulk updates require a filter, 1–50 targets, ≤ 10,000 rows per target (default 1,000), and cannot change identity columns | bounded blast radius; identity changes need the single-record path with dependency checks |
| I-26 | Inferred relationships (`<x>_id` naming) are shown with confidence but never used for write safety; administrators can accept them as configured relationships | avoids treating guesses as constraints |
| I-27 | Customer test fixtures: role `sn_fixture_app` (SELECT/UPDATE only) and databases `sn_fixture_tenant_a/b/c` and `sn_fixture_bench` created by `db/fixtures/customer-fixtures.sql`; password `FIXTURE_DATABASE_PASSWORD` in `/.env` | synthetic, isolated data; never production credentials |

### Open questions: **APPROVAL REQUIRED**

| ID | Question | Alternatives | Recommendation |
|---|---|---|---|
| D-08 | Production key management | env-provided KEK / cloud KMS / HashiCorp Vault | Cloud KMS (provider per hosting decision D-14); local file key for dev |
| D-09 | Approval policy for writes | self-approve / second approver per environment | Configurable per environment; production defaults to second approver. **Currently implemented: self-approval allowed (I-23)** |
| D-11 | Audit retention | fixed / per-org configurable | 1 year default, per-org configurable, export API |
| D-12 | AI provider and data policy | hosted API / self-hosted model | Hosted API behind trait; metadata-only default; per-org opt-in |
| D-14 | Deployment target | containers on Kubernetes / VM + systemd / PaaS | Container image; orchestrator chosen with ops team |
| D-15 | Target-DB network reachability | direct from API / per-customer relay agent | Direct first; agent considered with future infra-agent work |
| D-16 | Production audit anchoring | none (local chains only) / signed checkpoints exported to WORM storage / external transparency log | KMS-signed checkpoint heads exported periodically to WORM object storage (with D-08/D-14) |
| D-17 | Recovery-code login behaviour | sign in only / sign in and force TOTP re-enrollment | Currently sign in only (code consumed, audited); decide whether to force re-enrollment |
| D-18 | Endpoint host restrictions (SSRF) | any host / per-organization allowlist / deny private and loopback ranges outside `local` | Deny loopback, link-local and platform-database hosts outside `APP_ENV=local`; per-organization allowlist for private ranges. **Currently any hostname or IP is accepted** |
| D-19 | Organization Admin data access | explicit self-grant (current, I-19) / implicit schema.read for admins / implicit read and write | Keep explicit grants; optionally add implicit `schema.read` for admins |
| D-20 | MongoDB connector timing and test environment | Docker container / managed test cluster / defer | Defer until a test server is available (A-30); the model is ready for a document variant |
