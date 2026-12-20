# StackNerve Backend

Rust modular-monolith backend for StackNerve, a multi-organization database management platform.

**Current state: Phase 3.** Implemented so far:

* Phase 1 foundation: configuration, platform database, explicit migrations, health endpoints,
  diagnostic logging.
* Phase 2: identity (username + password + TOTP, temporary-password onboarding, server-side sessions),
  organization administration, fixed RBAC and tamper-evident audit.
* Phase 3: projects and environments, PostgreSQL customer connections with encrypted and rotating
  credentials, versioned schema snapshots, a relationship graph, drift comparison, the Record Explorer,
  and previewed, approved and audited single-record and multi-tenant bulk updates.

The SQL workbench, AI features, monitoring and the MongoDB connector are not implemented yet.

* Architecture and decision register: [`docs/backend-architecture.md`](docs/backend-architecture.md)
* API contract: [`api/openapi.yaml`](api/openapi.yaml)

All commands below are for **Windows PowerShell**, run from the repository root (`C:\stack-nerve-backend`).

---

## 1. Prerequisites

| Tool | Version verified | Notes |
|---|---|---|
| Visual Studio Build Tools (C++ workload) | VS 18 | MSVC linker for the `x86_64-pc-windows-msvc` Rust toolchain |
| Rust (rustup, rustc, cargo) | rustc 1.100.1, cargo 1.100.1 | stable channel, pinned by `rust-toolchain.toml` |
| rustfmt / Clippy | 1.11.0 / 0.1.100 | installed as rustup components |
| PostgreSQL server + `psql` | 18.6 | existing local install, service `postgresql-x64-18` |
| Docker | not required | |

### Install

```powershell
# C++ build tools (elevated PowerShell): "Desktop development with C++"
winget install Microsoft.VisualStudio.2022.BuildTools --override "--quiet --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"

# Rust (user scope, no admin) with rustfmt + clippy
Invoke-WebRequest -Uri https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe -OutFile "$env:TEMP\rustup-init.exe"
& "$env:TEMP\rustup-init.exe" -y --default-toolchain stable --profile minimal -c rustfmt -c clippy
# open a new terminal (PATH now contains %USERPROFILE%\.cargo\bin)
```

### Verify the environment

```powershell
rustc --version
cargo --version
cargo fmt --version
cargo clippy --version

Get-Service postgresql-x64-18                       # Status must be Running
Start-Service postgresql-x64-18                     # elevated PowerShell, if Stopped
& "C:\Program Files\PostgreSQL\18\bin\psql.exe" --version
& "C:\Program Files\PostgreSQL\18\bin\pg_isready.exe" -h localhost -p 5432
```

---

## 2. Platform database (one-time)

The platform database stores StackNerve's own metadata. It is **not** a customer database.

| Object | Name | Purpose |
|---|---|---|
| Database | `stack_nerve_development` | created owned by `sn_migrator`; an existing DB owned by the superuser (as locally: `postgres`) is reused unchanged |
| Role | `sn_migrator` | runs migrations; owns schemas; no superuser/createdb/createrole |
| Role | `sn_app` | runtime API role; `CONNECT` + `SELECT/INSERT/UPDATE/DELETE` only, no DDL |
| Schema | `stacknerve` | platform tables |
| Schema | `stacknerve_migrations` | migration history; **no access** for `sn_app` |

Read [`db/bootstrap/local-bootstrap.sql`](db/bootstrap/local-bootstrap.sql) first. It only creates the objects
above, never drops anything, is safe to re-run, and refuses to continue if an existing role is privileged or
the database belongs to another owner. Run it as the PostgreSQL superuser; psql prompts for the superuser
password and then for the two new role passwords (sent as SCRAM hashes, never logged):

```powershell
& "C:\Program Files\PostgreSQL\18\bin\psql.exe" -h localhost -p 5432 -U postgres -d postgres -f db\bootstrap\local-bootstrap.sql
```

Using a GUI client (e.g. DBeaver) instead: psql meta-commands (`\if`, `\password`, `\connect`) are not
supported there; run the plain SQL statements from the script by hand, as `postgres`, with auto-commit on:
role/database statements in the `postgres` database, schema/privilege statements in `stack_nerve_development`.

Verify connectivity with the runtime role (prompts for the `sn_app` password):

```powershell
& "C:\Program Files\PostgreSQL\18\bin\psql.exe" -h localhost -p 5432 -U sn_app -d stack_nerve_development -c "select current_user, current_schema()"
```

---

## 3. Environment variables (`/.env`)

There is exactly **one** dotenv file: `.env` in the repository root. It is git-ignored and must never be committed.
Process environment variables override values in it. Configuration is validated at startup and every problem is
reported at once; each binary loads only the database password it needs.

| Variable | Required | Default | Rules |
|---|---|---|---|
| `APP_ENV` | yes | | `local`, `development`, `staging`, `production` |
| `APP_HOST` | no | `127.0.0.1` | IP address; must be loopback when `APP_ENV=local` |
| `APP_PORT` | no | `9999` | 1–65535 |
| `DATABASE_HOST` | yes | | |
| `DATABASE_PORT` | no | `5432` | 1–65535 |
| `DATABASE_NAME` | yes | | lowercase identifier |
| `DATABASE_SSL_MODE` | no | `prefer` | `disable`, `prefer`, `require`, `verify-ca`, `verify-full`; staging/production need `verify-ca`/`verify-full` |
| `DATABASE_SSL_ROOT_CERT` | no | | path to CA certificate (PEM) |
| `DATABASE_APP_USER` / `DATABASE_APP_PASSWORD` | yes for API | | runtime role |
| `DATABASE_MIGRATOR_USER` / `DATABASE_MIGRATOR_PASSWORD` | yes for migrations | | migration role |
| `DATABASE_POOL_MAX_CONNECTIONS` | no | `10` | 1–100 |
| `DATABASE_ACQUIRE_TIMEOUT_MS` | no | `3000` | 100–60000 |
| `DATABASE_STATEMENT_TIMEOUT_MS` | no | `5000` | 100–300000 (API sessions only) |
| `LOG_LEVEL` | no | `info` | tracing filter, e.g. `info,sqlx=warn` or `debug` |
| `SECRETS_ENCRYPTION_KEY` | yes for API | | base64 of 32 random bytes; encrypts TOTP secrets. Changing it makes enrolled authenticators unusable |
| `TRUSTED_PROXIES` | no | empty | comma-separated IPs/CIDRs whose `X-Forwarded-For` is trusted; leave empty locally |
| `DATABASE_TEST_NAME` | for integration tests | | separate local database used only by `tests/phase2.rs` and `tests/phase3.rs` |
| `CONNECTOR_CREDENTIALS_KEY` | yes for API | | base64 of 32 random bytes; encrypts customer database credentials (Phase 3). Generate like `SECRETS_ENCRYPTION_KEY`, but use a different value |
| `CONNECTOR_*` limits, `FIXTURE_DATABASE_PASSWORD` | no | | see §5A.4 |

Local example (fill in the two passwords yourself):

```dotenv
APP_ENV=local
APP_HOST=127.0.0.1
APP_PORT=9999
DATABASE_HOST=localhost
DATABASE_PORT=5432
DATABASE_NAME=stack_nerve_development
DATABASE_SSL_MODE=prefer
DATABASE_APP_USER=sn_app
DATABASE_APP_PASSWORD=
DATABASE_MIGRATOR_USER=sn_migrator
DATABASE_MIGRATOR_PASSWORD=
DATABASE_POOL_MAX_CONNECTIONS=10
DATABASE_ACQUIRE_TIMEOUT_MS=3000
DATABASE_STATEMENT_TIMEOUT_MS=5000
LOG_LEVEL=info,sqlx=warn
SECRETS_ENCRYPTION_KEY=
TRUSTED_PROXIES=
DATABASE_TEST_NAME=stack_nerve_test
CONNECTOR_CREDENTIALS_KEY=
```

Generate `SECRETS_ENCRYPTION_KEY` once (prints a new random key; paste it into `.env`, never commit it):

```powershell
$k = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($k); [Convert]::ToBase64String($k)
```

---

## 4. Build, migrate, run

```powershell
cargo fetch                                   # download dependencies (Cargo.lock is committed)
cargo build                                   # debug build of library + binaries (api, migrate, admin)
cargo run --bin stacknerve-migrate            # apply migrations explicitly (never automatic)
cargo run --bin stacknerve-api                # start the API on APP_HOST:APP_PORT; stop with Ctrl+C
```

The API starts even if the database is unavailable: `/health/live` stays 200 and `/health/ready` returns 503 until
the database becomes reachable. On Ctrl+C the server stops accepting connections, drains in-flight requests
(max 30 s per request), closes the database pool and logs `shutdown complete`.

## 5. Phase 2: first Super Admin, sign-in, administration and audit

### 5.1 Bootstrap the Platform Super Admin (once per database)

There is no registration endpoint. Run the operator command (it uses the migration role from `.env`):

```powershell
cargo run --bin stacknerve-admin -- bootstrap-super-admin --username platform.admin --display-name "Platform Admin"
```

It prints the username and a **temporary password once** (single use, valid 24 hours) and refuses to run a
second time. If the temporary password is lost or expires before activation:

```powershell
cargo run --bin stacknerve-admin -- bootstrap-super-admin --reissue
```

### 5.2 Activate an account and sign in (PowerShell, API running)

The same flow activates every account: the Super Admin and every user an administrator creates
(each gets a one-time temporary password). `$api` keeps cookies between calls.

```powershell
$base = "http://127.0.0.1:9999/api/v1"
$api  = New-Object Microsoft.PowerShell.Commands.WebRequestSession
function Send-Json($Method, $Path, $Body, $Headers = @{}) {
  Invoke-RestMethod -Method $Method -Uri "$base$Path" -WebSession $api -Headers $Headers `
    -ContentType "application/json" -Body ($Body | ConvertTo-Json -Compress -Depth 5)
}

# 1. Temporary password -> enrollment flow
$step = Send-Json Post "/auth/login" @{ username = "platform.admin"; password = Read-Host "Temporary password" }
$flow = $step.flow_token                      # $step.next_step is "totp_enrollment"

# 2. Authenticator setup: open the QR code (or type $enroll.secret into Google Authenticator)
$enroll = Send-Json Post "/auth/enrollment/totp" @{ flow_token = $flow }
[IO.File]::WriteAllText("$env:TEMP\stacknerve-totp.svg", $enroll.qr_svg); Start-Process "$env:TEMP\stacknerve-totp.svg"
$enroll.recovery_codes                        # store these 10 one-time codes offline now; shown only once

# 3. Confirm the code from the app, then choose the permanent password (12-128 characters)
Send-Json Post "/auth/enrollment/totp/verify" @{ flow_token = $flow; code = Read-Host "Authenticator code" }
$pw = Read-Host "New password"
Send-Json Post "/auth/enrollment/password" @{ flow_token = $flow; new_password = $pw; confirm_password = (Read-Host "Confirm password") }
Remove-Item "$env:TEMP\stacknerve-totp.svg"

# 4. Normal sign-in: password, then a NEW authenticator code (each code is accepted once)
$step = Send-Json Post "/auth/login" @{ username = "platform.admin"; password = $pw }
$session = Send-Json Post "/auth/login/totp" @{ flow_token = $step.flow_token; code = Read-Host "Authenticator code" }
$csrf = @{ "X-CSRF-Token" = $session.csrf_token }     # required on every POST/PUT/DELETE
$session.session | Select-Object expires_at, idle_expires_at, permissions
```

A recovery code can replace the authenticator code in step 4: `@{ flow_token = ...; recovery_code = "XXXXX-XXXXX" }`.

### 5.3 Administration examples

```powershell
# Super Admin: create an organization and its first Organization Admin (temporary password shown once)
$idem = @{ "X-CSRF-Token" = $session.csrf_token; "Idempotency-Key" = [guid]::NewGuid().ToString() }
$org = Send-Json Post "/platform/organizations" @{ slug = "pci"; name = "PCI"; initial_admin = @{ username = "pci.admin"; display_name = "PCI Admin" } } $idem
$org.credential                                     # give these to the Organization Admin out of band
Invoke-RestMethod "$base/platform/organizations" -WebSession $api
Invoke-RestMethod "$base/platform/organizations/$($org.organization.id)/users" -WebSession $api   # read-only
Invoke-RestMethod "$base/platform/audit/security-events?limit=20" -WebSession $api              # all organizations
# Recovery: the initial Organization Admin never activated (lost/expired temporary password) and the
# organization has no active admin. Returns a new one-time temporary password; the old one stops working.
Send-Json Post "/platform/organizations/$($org.organization.id)/initial-admin/temporary-password" @{} $csrf

# Organization Admin (after signing in as pci.admin): developers, bundles, IP allowlist, own audit
$idem = @{ "X-CSRF-Token" = $session.csrf_token; "Idempotency-Key" = [guid]::NewGuid().ToString() }
$dev = Send-Json Post "/organization/members" @{ username = "dev.one"; display_name = "Developer One"; role = "DEVELOPER"; initial_access = "enabled" } $idem
$idem["Idempotency-Key"] = [guid]::NewGuid().ToString()
Send-Json Post "/organization/members/$($dev.member.id)/grants" @{ bundle = "DATABASE_READ"; scope = @{ type = "organization" } } $idem
Send-Json Put  "/organization/members/$($dev.member.id)/ip-allowlist" @{ entries = @("127.0.0.1/32") } $csrf
Invoke-RestMethod "$base/organization/audit/security-events?limit=20" -WebSession $api

# Sign out (revokes the session immediately)
Invoke-RestMethod -Method Post "$base/auth/logout" -WebSession $api -Headers $csrf
```

`Invoke-RestMethod` throws on 4xx/5xx; the RFC 9457 body is in `$_.ErrorDetails.Message`.
All endpoints, request and response schemas: [`api/openapi.yaml`](api/openapi.yaml).

### 5.4 Audit integrity (operator commands, migration role)

```powershell
cargo run --bin stacknerve-admin -- audit-verify          # recompute every hash chain and checkpoint; exit 1 if broken
cargo run --bin stacknerve-admin -- audit-checkpoint      # fold settled database-activity events into chained checkpoints
```

### 5.5 Postman collection

[`api/postman/StackNerve.postman_collection.json`](api/postman/StackNerve.postman_collection.json) covers every
Phase 2 and Phase 3 endpoint (118 requests, 210 assertions). It runs health, Super Admin activation and sign-in,
organization creation, initial-admin reissue, Organization Admin activation and administration, audit with
labels and cursor pagination, the negative cases (generic 401, CSRF 403, role 403, 409 conflicts), and
session revocation. Phase 3 adds folders 5 and 6:

* projects, environments, an endpoint, credentials and rotation, connections;
* snapshots, tables, graph, relationships and drift;
* records and lookups;
* single-record and multi-tenant bulk updates, with validation, CSRF, unknown-tenant 404,
  digest-mismatch, idempotency and replay failures;
* Super Admin isolation from customer data. TOTP codes are computed in pre-request scripts from the secret captured during
enrollment. The session cookie stays in the cookie jar, and the CSRF token is captured from the sign-in response.

The collection file holds no credentials. In Postman: **Import** the file, then set these collection
variables' *current values*: `baseUrl`, `superAdminUsername`, `superAdminTemporaryPassword` (a
never-activated Super Admin), `newPassword` and `fixturePassword` (the `FIXTURE_DATABASE_PASSWORD`
value; folder 5 needs the fixtures from §5A.1). Then run the collection in folder order. Each run creates
one organization, its admin and one developer, so run it against a database where that is acceptable.

Command-line run with newman (uses Node.js; the values are typed at the prompt and not stored):

```powershell
$u = Read-Host "Super Admin username"; $t = Read-Host "Temporary password" -AsSecureString; $p = Read-Host "New permanent password" -AsSecureString
$plain = { param($s) [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)) }
npx --yes newman@6 run api\postman\StackNerve.postman_collection.json --env-var "superAdminUsername=$u" `
  --env-var "superAdminTemporaryPassword=$(& $plain $t)" --env-var "newPassword=$(& $plain $p)" `
  --env-var "fixturePassword=$((Select-String -Path .env -Pattern '^FIXTURE_DATABASE_PASSWORD=(.*)$').Matches[0].Groups[1].Value)"
```

**Postman MCP server (optional).** With it, Claude Code can work with your Postman workspace. Create a
Postman API key (Postman, then Settings, then API keys), then register the server yourself. Type the key
only in your own terminal, never in chat:

```powershell
$env:POSTMAN_API_KEY = Read-Host "Postman API key"
claude mcp add postman --scope user --env "POSTMAN_API_KEY=$env:POSTMAN_API_KEY" -- npx -y @postman/postman-mcp-server
claude mcp list
```

---

## 5A. Phase 3: customer databases, schema intelligence and safe data operations

StackNerve connects to **customer** PostgreSQL databases through registered connections. The objects are
the project, its environments (one can be marked production), the database endpoint (host, port, TLS),
credential profiles (stored encrypted, never returned), logical databases and connections. After that
come schema snapshots, tables, the relationship graph, drift, the Record Explorer and previewed,
approved and audited updates. See `docs/backend-architecture.md` §6 for the design.

### 5A.1 Local customer fixtures (synthetic test data)

Phase 3 tests and the Postman collection use **synthetic** customer databases on the same local PostgreSQL
server. They never use real customer or production credentials. The script creates only:

* role `sn_fixture_app`, which has SELECT and UPDATE only;
* the owner role `sn_fixture_owner`;
* databases `sn_fixture_tenant_a`, `sn_fixture_tenant_b` and `sn_fixture_tenant_c`. A and C are
  identical; B drifts on purpose;
* database `sn_fixture_bench`, with 2,000 tables and 1,999 foreign keys.

It never drops anything and is safe to re-run.

1. Put a random password for the fixture role in `.env` (once):

```powershell
$k = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($k)
Add-Content -Encoding utf8 .env ("FIXTURE_DATABASE_PASSWORD=" + ([Convert]::ToBase64String($k) -replace '[+/=]', 'x'))
```

2. Create the fixtures as `postgres`. psql prompts for the `postgres` password:

```powershell
$fx = (Select-String -Path .env -Pattern '^FIXTURE_DATABASE_PASSWORD=(.*)$').Matches[0].Groups[1].Value
& "C:\Program Files\PostgreSQL\18\bin\psql.exe" -h localhost -p 5432 -U postgres -d postgres -v "fixture_password=$fx" -f db\fixtures\customer-fixtures.sql
```

3. Apply the Phase 3 migration to the development and test databases:

```powershell
cargo run --bin stacknerve-migrate
$env:DATABASE_NAME = "stack_nerve_test"; cargo run --bin stacknerve-migrate; Remove-Item Env:DATABASE_NAME
```

### 5A.2 Access model

* The Organization Admin role holds `connection.read` and `connection.manage`. That covers projects,
  environments, endpoints, credentials, connections, rotation, relationships and drift acceptance. It
  does **not** include reading schemas or data. An admin who needs data access grants itself a bundle,
  and the grant is audited.
* Developers need bundles at organization, project, environment or connection scope:
  * `DATABASE_READ`: schema and records;
  * `DATABASE_WRITE`: single-record updates;
  * `BULK_UPDATE`: multi-database updates;
  * `PRODUCTION_WRITE`: required in addition for writes to production environments.
* A connection the caller cannot read answers `404`. The Platform Super Admin has no customer-database
  access.

### 5A.3 Example (PowerShell, after signing in as an Organization Admin as in §5.2: `$api`, `$base`, `$csrf`)

```powershell
function Invoke-Sn($method, $path, $body, [switch]$idem) {
  $headers = $csrf.Clone(); if ($idem) { $headers["Idempotency-Key"] = [guid]::NewGuid().ToString() }
  $json = if ($body) { $body | ConvertTo-Json -Depth 10 } else { $null }
  Invoke-RestMethod -Method $method -Uri "$base$path" -WebSession $api -Headers $headers -ContentType "application/json" -Body $json
}
# Data access for the admin itself (explicit, audited); $adminId = (Invoke-Sn GET "/auth/session").user.id
Invoke-Sn POST "/organization/members/$adminId/grants" @{ bundle = "DATABASE_WRITE"; scope = @{ type = "organization" } } -idem
# Project, environment, endpoint, credential, logical database, connection
$proj = Invoke-Sn POST "/projects" @{ slug = "shop"; name = "Shop" } -idem
$env1 = Invoke-Sn POST "/projects/$($proj.id)/environments" @{ slug = "staging"; name = "Staging" } -idem
$ep   = Invoke-Sn POST "/database-endpoints" @{ name = "Local"; engine = "postgresql"; host = "localhost"; port = 5432; tls_mode = "prefer" } -idem
$pw   = Read-Host "Database password for sn_fixture_app" -AsSecureString
$prof = Invoke-Sn POST "/database-endpoints/$($ep.id)/credential-profiles" @{ name = "app"; username = "sn_fixture_app"; password = [Net.NetworkCredential]::new("", $pw).Password } -idem
$db   = Invoke-Sn POST "/database-endpoints/$($ep.id)/databases" @{ database_name = "sn_fixture_tenant_a" } -idem
$conn = Invoke-Sn POST "/connections" @{ name = "tenant A"; environment_id = $env1.id; logical_database_id = $db.id; credential_profile_id = $prof.id; access_mode = "read_write" } -idem
Invoke-Sn POST "/connections/$($conn.id)/test"
# Schema snapshot, tables, relationship graph
Invoke-Sn POST "/connections/$($conn.id)/snapshots"
Invoke-Sn GET  "/connections/$($conn.id)/tables?schema=shop&limit=50"
Invoke-Sn GET  "/connections/$($conn.id)/graph?schema=shop&table=customers&depth=2"
# Records and a safe single-record update: preview -> approve -> execute
Invoke-Sn GET  "/connections/$($conn.id)/tables/shop/customers/records?limit=20"
$op = Invoke-Sn POST "/connections/$($conn.id)/tables/shop/customers/record-updates" @{ key = @{ id = 3 }; changes = @{ note = "checked" } }
$op.summary
Invoke-Sn POST "/data-operations/$($op.id)/approve" @{ preview_digest = $op.preview_digest }
(Invoke-Sn POST "/data-operations/$($op.id)/execute" -idem).targets
```

A multi-tenant bulk update uses `POST /api/v1/data-operations/bulk-updates` with `connection_ids`, an
optional `baseline_connection_id`, `table`, a non-empty `filter` (`eq`, `in`, `is_null`, `is_not_null`),
`changes` and `max_rows_per_target`. Approval and execution work the same way. Every target is reported
separately: `succeeded`, `failed` (retry with a new `Idempotency-Key`), `not_applied` (preview again)
or `uncertain` (`POST /api/v1/data-operations/{id}/reconcile`).

### 5A.4 Optional connector limits (`.env`)

| Variable | Default | Range | Meaning |
|---|---|---|---|
| `CONNECTOR_CREDENTIALS_KEY` | (required for API) | base64 of 32 bytes | encrypts customer credentials and stored change specifications; separate from `SECRETS_ENCRYPTION_KEY` |
| `CONNECTOR_POOL_GLOBAL_MAX` | `32` | 1–1000 | customer connections across all pools (per API process) |
| `CONNECTOR_POOL_MAX_PER_CONNECTION` | `4` | 1–32 | connections per registered-connection pool |
| `CONNECTOR_STATEMENT_TIMEOUT_MS` | `15000` | 500–25000 | server-side statement timeout on customer sessions |
| `CONNECTOR_CONNECT_TIMEOUT_MS` | `5000` | 500–20000 | connect and pool-acquire timeout |
| `CONNECTOR_BULK_CONCURRENCY` | CPU cores, max 8 | 1–64 | targets inspected or executed concurrently |
| `FIXTURE_DATABASE_PASSWORD` | (tests only) | | password of the synthetic `sn_fixture_app` role |

## 6. Quality checks

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test                                                    # unit + HTTP tests, no database needed
cargo test --test database -- --ignored --test-threads=1      # Phase 1 PostgreSQL tests (development database)
cargo test --test phase2 -- --ignored --test-threads=1        # Phase 2 tests (test database, see below)
cargo test --test phase2 -- --ignored --nocapture audit_write_benchmark   # prints audit throughput
cargo test --test phase3 -- --ignored --test-threads=1 --nocapture         # Phase 3 tests (test database + fixtures, §5A.1)
```

The Phase 2 tests create organizations and users, so they use a separate database `DATABASE_TEST_NAME`
(migrated automatically by the tests). Create it once with the same bootstrap script, as `postgres`:

```powershell
& "C:\Program Files\PostgreSQL\18\bin\psql.exe" -h localhost -p 5432 -U postgres -d postgres -v db_name=stack_nerve_test -f db\bootstrap\local-bootstrap.sql
```

To run any binary against another database for one terminal session, override the variable
(process variables take precedence over `.env`):

```powershell
$env:DATABASE_NAME = "stack_nerve_test"; cargo run --bin stacknerve-migrate; Remove-Item Env:DATABASE_NAME
```

## 7. Verify the running server

In a second terminal while the API runs (`curl.exe` ships with Windows; `-i` shows status and headers):

```powershell
curl.exe -i http://127.0.0.1:9999/health/live
curl.exe -i http://127.0.0.1:9999/health/ready
```

Expected: `200 {"status":"ok"}` and `200 {"status":"ready","checks":{"database":"up"}}`
(or `503 {"status":"not_ready","checks":{"database":"down"}}` when the database is unavailable).

PowerShell-native alternative (status code only for 503, because `Invoke-WebRequest` throws on non-2xx):

```powershell
Invoke-RestMethod http://127.0.0.1:9999/health/live
Invoke-RestMethod http://127.0.0.1:9999/health/ready
```

---

## 8. Local logs

Logs go to the terminal (stdout), one line per event: timestamp, level, module, message, `key=value` fields.
Passwords, temporary passwords, TOTP secrets and codes, recovery codes, session/CSRF/flow tokens,
request/response bodies and query parameters are never logged. Security events go to the audit tables, not to the log. Change verbosity with `LOG_LEVEL` in `.env`.

```powershell
# Run and capture to a temporary file outside the repository (still printed to the terminal)
cargo run --bin stacknerve-api 2>&1 | Tee-Object -FilePath "$env:TEMP\stacknerve-backend.log"

# Follow the captured file from another terminal
Get-Content "$env:TEMP\stacknerve-backend.log" -Wait

# Errors and warnings only
Select-String -Path "$env:TEMP\stacknerve-backend.log" -Pattern "ERROR|WARN"

# Database connection problems (kind=authentication | unreachable | database_missing | tls | timeout | ...)
Select-String -Path "$env:TEMP\stacknerve-backend.log" -Pattern "platform database|kind="

# Startup and shutdown lifecycle
Select-String -Path "$env:TEMP\stacknerve-backend.log" -Pattern "starting stacknerve-api|HTTP server listening|shutdown|failed to bind"

# Remove the capture when done
Remove-Item "$env:TEMP\stacknerve-backend.log"
```

Note: in Windows PowerShell 5.1, lines written to stderr through `2>&1` (Cargo's own build messages) are shown as
`NativeCommandError` records; that is PowerShell formatting, not an application error. Log lines from the application
go to stdout.

---

## 9. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `cargo`/`rustc` is not recognized | Rust not installed or terminal opened before install | install (section 1), open a new terminal; or `$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"` |
| `linker 'link.exe' not found` | MSVC build tools missing | install VS Build Tools C++ workload (section 1) |
| Cargo dependency download/compile failure | network/proxy or corrupted cache | `cargo fetch` again; check proxy (`$env:HTTPS_PROXY`); `cargo clean`; confirm `rustc --version` ≥ 1.100 |
| `error: invalid configuration: - X is required` | `.env` missing or incomplete | create/complete `.env` (section 3); all problems are listed together |
| log `kind="unreachable"` / `pg_isready` reports no response | PostgreSQL service stopped or wrong host/port | `Get-Service postgresql-x64-18`; `Start-Service postgresql-x64-18` (elevated); check `DATABASE_HOST`/`DATABASE_PORT` |
| log `kind="authentication"` (`password authentication failed for user`) | wrong password, or role does not exist | check `DATABASE_APP_*`/`DATABASE_MIGRATOR_*`; test with `psql -U sn_app` (section 2); reset with `\password sn_app` as superuser |
| log `kind="database_missing"` | incorrect `DATABASE_NAME` or bootstrap not run | `psql -U postgres -c "\l"`; fix `DATABASE_NAME` or run bootstrap. There is no `DATABASE_URL`: connection settings are the separate `DATABASE_*` variables |
| log `kind="permission_denied"` | role lacks grants | re-run the bootstrap script (idempotent) as superuser |
| log `kind="tls"` | TLS mode not supported by server or CA not trusted | locally use `DATABASE_SSL_MODE=prefer`; remote: set `DATABASE_SSL_ROOT_CERT` |
| `failed to bind 127.0.0.1:9999 ... (os error 10048)` | port already in use | `Get-NetTCPConnection -LocalPort 9999 -State Listen` then stop that process, or change `APP_PORT` |
| `stacknerve-migrate` fails with `expected search_path ... "stacknerve"` | bootstrap not applied to this database | run the bootstrap script, then migrate again |
| `stacknerve-migrate` fails with `permission denied` or `lock timeout` | wrong role in `DATABASE_MIGRATOR_USER`, or another session holds locks | use `sn_migrator`; find blockers via `pg_stat_activity` as superuser |
| `/health/ready` returns 503 | database unreachable/auth failure/timeout | look for the `readiness check failed` WARN line; its `kind=` field names the cause |
| `invalid configuration: - SECRETS_ENCRYPTION_KEY ...` | key missing or not the base64 of exactly 32 bytes | generate one (section 3) and put it in `.env` |
| sign-in always returns `401 invalid_credentials` | wrong username/password, temporary password used or expired, account not active, or source IP outside the user's allowlist (deliberately not distinguished) | Organization Admin: `POST /organization/members/{id}/temporary-password` (never-activated users) or check status/allowlist; Super Admin before activation: `stacknerve-admin bootstrap-super-admin --reissue`; initial Organization Admin never activated: Super Admin `POST /platform/organizations/{id}/initial-admin/temporary-password` |
| authenticator code rejected | phone clock off by more than 30 s, or the code was already used (each 30 s code is accepted once) | sync the phone's time; wait for the next code |
| `429 too_many_attempts` | 10 failed sign-ins for the username or 100 for the address in 15 minutes | wait for `Retry-After` seconds |
| `403 csrf_failed` on POST/PUT/DELETE | missing `X-CSRF-Token` header | send the `csrf_token` returned by `/auth/login/totp` |
| `428 idempotency_key_required` | creation request without `Idempotency-Key` | send a new unique key (8–128 characters) per creation |
| `stacknerve-admin` says `already been bootstrapped` | the Super Admin already exists (one-time command) | sign in; use `--reissue` only while the Super Admin was never activated |
| `audit-verify` reports `BROKEN` and exits 1 | audit rows were altered outside the application | treat as a security incident; the message names the stream and sequence number |
| Phase 2 tests fail with `database_missing` | test database not created | create `stack_nerve_test` (section 6) |
