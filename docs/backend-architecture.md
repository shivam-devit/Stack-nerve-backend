# StackNerve Backend Architecture

Status: **Phase 1 baseline** (foundation implemented; product features designed, not implemented).
Scope source: StackNerve Phase 1 brief. Items marked **APPROVAL REQUIRED** are recommendations, not decisions.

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
| `identity` | users, password hashes, TOTP secrets, recovery codes, sessions | evaluate permissions |
| `tenancy` | organizations, projects, environments, memberships | access target DBs |
| `authorization` | roles, grants, permission evaluation | perform I/O on target DBs |
| `connections` | connection registry, encrypted credentials, rotation, pool registry, global budgets | expose raw credentials outside the module |
| `connectors` | `DatabaseConnector` trait + capability traits; `postgres` adapter | know about orgs/users/RBAC |
| `explorer` | schema/relationship discovery, metadata caching | run user SQL |
| `workbench` | workspaces/tabs, query execution, cancellation, result paging | bypass authorization or audit |
| `dataops` | previewed, approved, transactional updates & bulk operations | run without audit record |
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

* Every tenant-owned platform table carries `organization_id` (non-null, FK). Child tables also carry
  their parent ids so authorization can be checked without extra joins.
* **All** repository functions take an `OrganizationScope` (validated org id from the authenticated session)
  and include `organization_id = $1` in every query. There is no query API without a scope.
* Defense in depth: PostgreSQL Row-Level Security on tenant tables keyed by a per-transaction
  `SET LOCAL stacknerve.organization_id`. **APPROVAL REQUIRED** (D-07).
* Target databases are isolated per connection: separate pools, separate credentials, never shared across orgs.
* IDs are UUIDv7 (time-ordered, non-guessable enough for URLs; authorization never relies on secrecy of ids).

---

## 4. Identity, sessions, TOTP

### 4.1 Lifecycle (approved requirements)

1. **Admin provisions** a user (email, org membership, roles). No self-registration.
2. System issues a **single-use, time-limited setup token** (hash stored, cleartext delivered once).
3. User sets **their own password** (Argon2id hash; breached/weak password checks) and **enrolls TOTP**.
4. Login = password + TOTP code (RFC 6238, SHA-1, 6 digits, 30 s step, ±1 step skew;
   Google Authenticator compatible). Used time-steps are recorded to prevent replay.
5. Session issued with **absolute maximum lifetime 120 minutes**; no extension beyond that.

```mermaid
sequenceDiagram
    participant U as User
    participant API as stacknerve-api
    participant P as Platform DB
    U->>API: POST /auth/login (email, password)
    API->>P: load user + Argon2id hash (constant-time path for unknown users)
    API-->>U: 200 mfa_required (short-lived challenge id)
    U->>API: POST /auth/totp (challenge, code)
    API->>P: verify code, reject reused time-step, create session (expires_at = now + 120 min)
    API-->>U: Set-Cookie: session (HttpOnly, Secure, SameSite=Strict)
    Note over API,P: Every request: lookup session hash, check expires_at, revoked_at, user status
```

* Session token: 256-bit random; only its SHA-256 hash is stored. Server-side sessions (revocable),
  not self-contained JWTs.
* Idle timeout inside the 120-minute cap: **APPROVAL REQUIRED** (D-04).
* TOTP secret encrypted at rest with the same envelope encryption as DB credentials.
* Recovery: one-time recovery codes (hashed) issued at enrollment, plus admin-initiated TOTP reset that
  invalidates all sessions and requires re-enrollment. Exact recovery policy: **APPROVAL REQUIRED** (D-05).
* Login throttling per account and per source IP; generic error messages.

---

## 5. Authorization (RBAC)

* Grants: `(principal, role, scope)` where scope ∈ {organization, project, environment, database connection}.
* Permissions are fine-grained verbs (`connection.read`, `schema.read`, `query.execute.read`,
  `query.execute.write`, `data.update`, `data.bulk_update`, `credential.rotate`, `audit.read`, …).
  Roles are named permission sets.
* Evaluation: effective permissions = union of grants on the target scope and all ancestors
  (org ⊃ project ⊃ environment ⊃ connection). Deny rules are not supported initially (simpler, auditable).
* Implementation: load the principal's grants once per request (single indexed query), evaluate in memory
  with a `HashMap<ScopeId, PermissionSet>` (bitset). No per-check database calls (avoids N+1).
* Authorization is enforced in the **application layer** (use cases), not only in HTTP routes.
* Built-in role catalogue and whether orgs may define custom roles: **APPROVAL REQUIRED** (D-06).

---

## 6. Connector architecture (target databases)

```mermaid
classDiagram
    class DatabaseConnector {
      <<trait>>
      +engine() Engine
      +capabilities() CapabilitySet
      +test_connection(cfg) Result
    }
    class SchemaIntrospection { <<trait>> +list_schemas() +describe_tables() +relationships() }
    class QueryExecution { <<trait>> +execute(stmt, limits) +cancel(handle) }
    class TransactionalDml { <<trait>> +preview(change) +apply_in_tx(changes) }
    class PerformanceMetrics { <<trait future>> }
    DatabaseConnector <|.. PostgresConnector
    SchemaIntrospection <|.. PostgresConnector
    QueryExecution <|.. PostgresConnector
    TransactionalDml <|.. PostgresConnector
```

* `DatabaseConnector` is the minimal common trait; features are **capability traits**. The registry returns
  `Option<&dyn Capability>`, so UI/API can disable unsupported features per engine.
* PostgreSQL adapter uses SQLx (runtime queries, never compile-time macros against customer schemas).
* Engine-specific SQL lives only in the adapter. Application modules never build engine SQL.

### 6.1 Credentials and encryption

* Envelope encryption: each secret encrypted with a random data key (AES-256-GCM, AAD = connection id +
  org id + version); data key wrapped by a key-encryption key from a **KeyProvider** trait
  (local file key in development; cloud KMS/Vault in production: **APPROVAL REQUIRED**, D-08).
* Plaintext exists only in memory while opening connections; wrapped in `secrecy::SecretString`
  (redacted `Debug`, zeroized on drop). Never logged, never returned by any API.
* Rotation: new credential version written, pools drained and recreated, old version retained for audit
  then destroyed. KEK rotation re-wraps data keys without touching ciphertexts.
* Recommended: customers register least-privileged roles; StackNerve warns when a connection uses a superuser.

### 6.2 Pool lifecycle and global budgets

* One lazily-created pool per (connection, credential version), held in a `PoolRegistry`
  (`HashMap<ConnectionId, PoolEntry>` behind an async `RwLock`).
* Bounds: per-pool max (default small, e.g. 5), **global connection budget** across all target pools
  enforced with a `tokio::sync::Semaphore`; idle pools evicted (LRU + idle timeout); acquire timeout always set.
* Platform pool is separate and bounded by `DATABASE_POOL_MAX_CONNECTIONS` (implemented in Phase 1).
* Each target session sets `application_name='stacknerve'`, `statement_timeout`, `idle_in_transaction_session_timeout`.

### 6.3 Schema discovery and relationships

* Set-based catalog queries (`pg_catalog`), one query per object class per schema, never per table (no N+1).
* Produces a metadata graph: tables, columns, types, PK, FK (incl. composite), indexes, row estimates.
  PK/FK dependency inspection = graph traversal in memory (`HashMap<TableId, Vec<Edge>>`).
* Cached per connection with explicit refresh and TTL; cache keyed by connection + credential version.

### 6.4 Query execution and cancellation

* Each tab executes on a dedicated pooled connection for the duration of a query.
* Limits: server-side `statement_timeout`, row cap and byte cap on results; results streamed and paged,
  never fully buffered without bound.
* Cancellation: store backend PID at start; cancel via `pg_cancel_backend(pid)` on a separate connection,
  plus client-side future drop. Cancellation is authorized (only the owner or an admin).
* Read vs write classification: statements run in a `READ ONLY` transaction unless the user holds the
  write permission and explicitly requests write mode. Classification is a guard, not the security boundary;
  the security boundary is the target DB role's privileges plus RBAC.

### 6.5 Safe updates, bulk operations, transactions

* Every mutation is **previewed** (affected-row count via the same predicate inside a transaction that is
  rolled back, or `EXPLAIN`), then **approved**, then applied in a single transaction with
  `SET LOCAL statement_timeout` and an expected-row-count guard: if affected rows ≠ approved count, rollback.
* Bulk operations are batched (set-based `UPDATE … FROM (VALUES …)`), bounded batch size, one transaction
  per operation by default; partial-commit batching only with explicit user choice.
* Primary key required for row-level edits; tables without PK are read-only in the editor.
* Before-images of changed rows are captured into audit (size-capped) to support manual reversal.
* Approval workflow (self-approval vs second approver, per environment): **APPROVAL REQUIRED** (D-09).

---

## 7. Audit

* Append-only `audit_event` table in the platform DB: actor, org/project/env/connection, action, target,
  statement fingerprint, approved/affected row counts, outcome, timing, request id. Runtime role gets
  `INSERT, SELECT` only (no `UPDATE/DELETE`).
* The audit record is written in the same platform transaction that records the operation's state change;
  a mutating use case cannot complete without it.
* SQL text storage: full SQL text vs fingerprint + redacted literals: **APPROVAL REQUIRED** (D-10).
* Retention/export policy: **APPROVAL REQUIRED** (D-11).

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
  `Idempotency-Key` for mutating bulk operations. Versioning strategy: **APPROVAL REQUIRED** (D-13).
* Contract: `api/openapi.yaml` is canonical and updated in the same change as the endpoint.
* Every request bounded: 30 s request timeout, 64 KiB body limit in Phase 1 (raised per-route when needed).

---

## 11. Security model and threat summary

| Threat | Control |
|---|---|
| Cross-tenant data access | mandatory org scope in all queries; RLS (D-07); per-connection pools |
| Credential theft from platform DB | envelope encryption, KEK outside DB, secrets never logged/returned |
| Session theft / fixation | random 256-bit tokens, hash-only storage, HttpOnly+Secure+SameSite cookies, 120-min cap, revocation |
| Brute force | Argon2id, throttling, TOTP with replay protection |
| Destructive SQL by mistake | read-only default, preview + approval + row-count guard, audit with before-images |
| Privilege escalation in StackNerve | RBAC in application layer, least-privileged platform roles (`sn_app` has no DDL) |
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
* Variable reference: see README "Environment variables".

---

## 13. Testing strategy

| Level | What | Phase 1 status |
|---|---|---|
| Unit | config validation, pool/connect options, error mapping, (later) RBAC evaluation, TOTP | implemented |
| HTTP | router via `tower::ServiceExt::oneshot`, graceful shutdown over real TCP | implemented |
| Platform DB integration | connectivity, migrations idempotency, least privilege, auth failure classification | implemented, `#[ignore]` (needs local DB) |
| Target-DB connector integration | PostgreSQL adapter against disposable databases | future |
| Security tests | tenant isolation, authorization matrix, secret redaction | future (per feature) |
| Performance | measured on real bottlenecks only (query paging, schema discovery on large catalogs) | future |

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

## 15. Phase 1 implementation map

| Responsibility | File |
|---|---|
| Bootstrap wiring | `src/app.rs`, `src/bin/stacknerve-api.rs`, `src/bin/stacknerve-migrate.rs` |
| Configuration | `src/config.rs` |
| HTTP server, middleware | `src/http/mod.rs`, `src/http/health.rs` |
| Application state | `src/state.rs` |
| Platform database | `src/db.rs`, `migrations/`, `sqlx.toml`, `db/bootstrap/local-bootstrap.sql` |
| Errors | `src/error.rs` |
| Diagnostics | `src/telemetry.rs`, `src/shutdown.rs` |
| API contract | `api/openapi.yaml` |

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

### Open questions: **APPROVAL REQUIRED**

| ID | Question | Alternatives | Recommendation |
|---|---|---|---|
| D-01 | Password hashing parameters | Argon2id (OWASP params) / bcrypt / scrypt | Argon2id, m=19 MiB, t=2, p=1 |
| D-02 | Session transport | HttpOnly cookie / bearer token | Cookie (HttpOnly, Secure, SameSite=Strict) + CSRF token for a browser UI |
| D-03 | Concurrent sessions per user | unlimited / limited / single | Limit to 3; oldest revoked |
| D-04 | Idle timeout within 120-min cap | none / 30 min / 15 min | 30 min idle, 120 min absolute |
| D-05 | TOTP recovery | recovery codes / admin reset only / both | Both: 10 one-time codes + admin reset with audit |
| D-06 | Roles | fixed catalogue / custom per org | Fixed catalogue first (Owner, Admin, Operator, Analyst, Viewer); custom later |
| D-07 | Tenant isolation defense in depth | app-level scope only / plus PostgreSQL RLS | Plus RLS on tenant tables |
| D-08 | Production key management | env-provided KEK / cloud KMS / HashiCorp Vault | Cloud KMS (provider per hosting decision D-14); local file key for dev |
| D-09 | Approval policy for writes | self-approve / second approver per environment | Configurable per environment; production defaults to second approver |
| D-10 | SQL text in audit | full text / fingerprint + redacted literals | Fingerprint + redacted literals by default; full text opt-in per org |
| D-11 | Audit retention | fixed / per-org configurable | 1 year default, per-org configurable, export API |
| D-12 | AI provider and data policy | hosted API / self-hosted model | Hosted API behind trait; metadata-only default; per-org opt-in |
| D-13 | API versioning | URL prefix `/v1` / header | URL prefix `/api/v1` for product endpoints (health stays unversioned) |
| D-14 | Deployment target | containers on Kubernetes / VM + systemd / PaaS | Container image; orchestrator chosen with ops team |
| D-15 | Target-DB network reachability | direct from API / per-customer relay agent | Direct first; agent considered with future infra-agent work |
