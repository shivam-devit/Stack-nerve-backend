# StackNerve Backend

Rust modular-monolith backend for StackNerve, a multi-organization database management platform.

**Current state: Phase 1 foundation.** Configuration, platform-database connectivity, explicit migrations,
an Axum server with `GET /health/live` and `GET /health/ready`, and local diagnostic logging.
No product features (auth, RBAC, connections, SQL workbench) are implemented yet.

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
| `APP_PORT` | no | `8080` | 1–65535 |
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

Local example (fill in the two passwords yourself):

```dotenv
APP_ENV=local
APP_HOST=127.0.0.1
APP_PORT=8080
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
```

---

## 4. Build, migrate, run

```powershell
cargo fetch                                   # download dependencies (Cargo.lock is committed)
cargo build                                   # debug build of library + both binaries
cargo run --bin stacknerve-migrate            # apply migrations explicitly (never automatic)
cargo run --bin stacknerve-api                # start the API on APP_HOST:APP_PORT; stop with Ctrl+C
```

The API starts even if the database is unavailable: `/health/live` stays 200 and `/health/ready` returns 503 until
the database becomes reachable. On Ctrl+C the server stops accepting connections, drains in-flight requests
(max 30 s per request), closes the database pool and logs `shutdown complete`.

## 5. Quality checks

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test                                                    # unit + HTTP tests, no database needed
cargo test --test database -- --ignored --test-threads=1      # PostgreSQL tests; needs .env + migrated DB
```

## 6. Verify the running server

In a second terminal while the API runs (`curl.exe` ships with Windows; `-i` shows status and headers):

```powershell
curl.exe -i http://127.0.0.1:8080/health/live
curl.exe -i http://127.0.0.1:8080/health/ready
```

Expected: `200 {"status":"ok"}` and `200 {"status":"ready","checks":{"database":"up"}}`
(or `503 {"status":"not_ready","checks":{"database":"down"}}` when the database is unavailable).

PowerShell-native alternative (status code only for 503, because `Invoke-WebRequest` throws on non-2xx):

```powershell
Invoke-RestMethod http://127.0.0.1:8080/health/live
Invoke-RestMethod http://127.0.0.1:8080/health/ready
```

---

## 7. Local logs

Logs go to the terminal (stdout), one line per event: timestamp, level, module, message, `key=value` fields.
Passwords, request/response bodies and query parameters are never logged. Change verbosity with `LOG_LEVEL` in `.env`.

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

## 8. Troubleshooting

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
| `failed to bind 127.0.0.1:8080 ... (os error 10048)` | port already in use | `Get-NetTCPConnection -LocalPort 8080 -State Listen` then stop that process, or change `APP_PORT` |
| `stacknerve-migrate` fails with `expected search_path ... "stacknerve"` | bootstrap not applied to this database | run the bootstrap script, then migrate again |
| `stacknerve-migrate` fails with `permission denied` or `lock timeout` | wrong role in `DATABASE_MIGRATOR_USER`, or another session holds locks | use `sn_migrator`; find blockers via `pg_stat_activity` as superuser |
| `/health/ready` returns 503 | database unreachable/auth failure/timeout | look for the `readiness check failed` WARN line; its `kind=` field names the cause |
