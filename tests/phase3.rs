//! Phase 3 integration tests: connection model, credentials, schema snapshots, relationship
//! graph, drift, Record Explorer, safe data operations, multi-tenant bulk updates, tenant
//! isolation and discovery benchmarks.
//!
//! They need the platform test database (`DATABASE_TEST_NAME`) and the synthetic customer
//! fixtures from `db/fixtures/customer-fixtures.sql` (`FIXTURE_DATABASE_PASSWORD` in `.env`).
//! Run with:
//!
//!     cargo test --test phase3 -- --ignored --test-threads=1 --nocapture

mod support;

use std::collections::HashMap;
use std::time::Instant;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use uuid::Uuid;

use support::*;

const FIXTURE_HOST: &str = "localhost";
const FIXTURE_PORT: u16 = 5432;
const FIXTURE_USER: &str = "sn_fixture_app";

fn fixture_password() -> String {
    let vars: HashMap<String, String> = match dotenvy::dotenv_iter() {
        Ok(iter) => iter.filter_map(Result::ok).collect(),
        Err(_) => HashMap::new(),
    };
    std::env::var("FIXTURE_DATABASE_PASSWORD")
        .ok()
        .or_else(|| vars.get("FIXTURE_DATABASE_PASSWORD").cloned())
        .expect("FIXTURE_DATABASE_PASSWORD must be set in .env (see db/fixtures)")
}

/// Direct connection to a fixture database (verification of effects outside the API).
async fn fixture_pool(database: &str) -> PgPool {
    let options = PgConnectOptions::new()
        .host(FIXTURE_HOST)
        .port(FIXTURE_PORT)
        .username(FIXTURE_USER)
        .password(&fixture_password())
        .database(database);
    PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options)
        .await
        .expect("fixture database reachable")
}

/// One organization with a project, staging + production environments, one endpoint, one
/// credential profile and read-write staging connections to the given fixture databases.
struct World {
    org: Uuid,
    admin: Client,
    project: Uuid,
    staging: Uuid,
    production: Uuid,
    endpoint: Uuid,
    profile: Uuid,
    databases: HashMap<String, Uuid>,
    connections: HashMap<String, Uuid>,
}

impl World {
    fn conn(&self, database: &str) -> Uuid {
        self.connections[database]
    }
}

async fn post(env: &Env, path: &str, body: Value, client: &Client) -> Resp {
    env.call_from(
        env.ip,
        Method::POST,
        path,
        Some(body),
        Some(client),
        Some(&unique("idem")),
    )
    .await
}

async fn get(env: &Env, path: &str, client: &Client) -> Resp {
    env.call(Method::GET, path, None, Some(client)).await
}

fn created(r: &Resp) -> Uuid {
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    uuid(&r.body["id"])
}

async fn connection(
    env: &Env,
    w: &mut World,
    database: &str,
    production: bool,
    mode: &str,
) -> Uuid {
    let environment: Uuid = if production { w.production } else { w.staging };
    let db_id = match w.databases.get(database) {
        Some(id) => *id,
        None => {
            let r = post(
                env,
                &format!("/api/v1/database-endpoints/{}/databases", w.endpoint),
                json!({"database_name": database}),
                &w.admin,
            )
            .await;
            let id = created(&r);
            w.databases.insert(database.to_owned(), id);
            id
        }
    };
    let r = post(
        env,
        "/api/v1/connections",
        json!({"name": unique(database), "environment_id": environment, "logical_database_id": db_id,
               "credential_profile_id": w.profile, "access_mode": mode}),
        &w.admin,
    )
    .await;
    created(&r)
}

async fn world(env: &Env, databases: &[&str]) -> World {
    let (sa, _) = env.super_admin().await;
    let (org, admin, admin_id) = env.organization(&sa).await;
    // The Organization Admin role manages connections but holds no data permissions by
    // itself: data access is an explicit (audited) grant, even for administrators.
    for bundle in ["DATABASE_WRITE", "BULK_UPDATE"] {
        let r = post(
            env,
            &format!("/api/v1/organization/members/{admin_id}/grants"),
            json!({"bundle": bundle, "scope": {"type": "organization"}}),
            &admin,
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    }
    let project = created(
        &post(
            env,
            "/api/v1/projects",
            json!({"slug": unique("p"), "name": "Shop"}),
            &admin,
        )
        .await,
    );
    let envs = format!("/api/v1/projects/{project}/environments");
    let staging = created(
        &post(
            env,
            &envs,
            json!({"slug": "staging", "name": "Staging"}),
            &admin,
        )
        .await,
    );
    let production = created(
        &post(
            env,
            &envs,
            json!({"slug": "production", "name": "Production", "is_production": true}),
            &admin,
        )
        .await,
    );
    let endpoint = created(
        &post(
            env,
            "/api/v1/database-endpoints",
            json!({"name": "Local fixtures", "engine": "postgresql", "host": FIXTURE_HOST, "port": FIXTURE_PORT, "tls_mode": "prefer"}),
            &admin,
        )
        .await,
    );
    let profile = created(
        &post(
            env,
            &format!("/api/v1/database-endpoints/{endpoint}/credential-profiles"),
            json!({"name": "fixture app", "username": FIXTURE_USER, "password": fixture_password()}),
            &admin,
        )
        .await,
    );
    let mut w = World {
        org,
        admin,
        project,
        staging,
        production,
        endpoint,
        profile,
        databases: HashMap::new(),
        connections: HashMap::new(),
    };
    for database in databases {
        let id = connection(env, &mut w, database, false, "read_write").await;
        w.connections.insert((*database).to_owned(), id);
    }
    w
}

async fn snapshot(env: &Env, w: &World, connection: Uuid) -> Value {
    let r = post(
        env,
        &format!("/api/v1/connections/{connection}/snapshots"),
        json!({}),
        &w.admin,
    )
    .await;
    assert!(
        r.status == StatusCode::CREATED || r.status == StatusCode::OK,
        "{:?}",
        r.body
    );
    r.body
}

async fn grant(env: &Env, w: &World, user: Uuid, bundle: &str, scope: Value) {
    let r = post(
        env,
        &format!("/api/v1/organization/members/{user}/grants"),
        json!({"bundle": bundle, "scope": scope}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
}

async fn developer(env: &Env, w: &World) -> (Uuid, Client) {
    let (id, username, secret) = env.member(&w.admin, "DEVELOPER").await;
    (id, env.login(&username, &secret).await)
}

/// Preview → approve → execute; returns the final operation view.
async fn run_operation(env: &Env, client: &Client, preview: &Resp) -> Resp {
    assert_eq!(preview.status, StatusCode::CREATED, "{:?}", preview.body);
    let id = uuid(&preview.body["id"]);
    let r = post(
        env,
        &format!("/api/v1/data-operations/{id}/approve"),
        json!({"preview_digest": preview.body["preview_digest"]}),
        client,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["status"], "approved");
    env.call_from(
        env.ip,
        Method::POST,
        &format!("/api/v1/data-operations/{id}/execute"),
        None,
        Some(client),
        Some(&unique("exec")),
    )
    .await
}

// ------------------------------------------------------------------ connection model

#[tokio::test]
#[ignore = "requires the platform test database and customer fixtures"]
async fn connection_registry_credentials_and_rotation() {
    let env = Env::new().await;
    let w = world(&env, &["sn_fixture_tenant_a"]).await;
    let a = w.conn("sn_fixture_tenant_a");
    let password = fixture_password();

    // Validation.
    let r = post(
        &env,
        "/api/v1/database-endpoints",
        json!({"name": "bad", "engine": "postgresql", "host": "not a host!", "port": 5432, "tls_mode": "prefer"}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{:?}", r.body);
    let r = post(
        &env,
        "/api/v1/database-endpoints",
        json!({"name": "bad", "engine": "mongodb", "host": "localhost", "port": 27017, "tls_mode": "prefer"}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{:?}", r.body);

    // Credentials never come back, and are stored encrypted.
    let r = get(
        &env,
        &format!(
            "/api/v1/database-endpoints/{}/credential-profiles",
            w.endpoint
        ),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.body.to_string().contains(&password));
    let stored: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT ciphertext FROM credential_versions WHERE profile_id = $1")
            .bind(w.profile)
            .fetch_all(&env.owner)
            .await
            .unwrap();
    assert_eq!(stored.len(), 1);
    assert!(
        !stored[0]
            .windows(password.len())
            .any(|w| w == password.as_bytes())
    );

    // Connection test and database discovery through the connector.
    let r = post(
        &env,
        &format!("/api/v1/connections/{a}/test"),
        json!({}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["database"], "sn_fixture_tenant_a");
    assert_eq!(r.body["current_user"], FIXTURE_USER);
    let r = post(
        &env,
        &format!(
            "/api/v1/database-endpoints/{}/discover-databases",
            w.endpoint
        ),
        json!({"credential_profile_id": w.profile}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let names: Vec<&str> = r.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["name"].as_str())
        .collect();
    assert!(names.contains(&"sn_fixture_tenant_b"), "{names:?}");

    let r = get(&env, &format!("/api/v1/connections/{a}"), &w.admin).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["credential_version"], 1);
    assert!(
        r.body["capabilities"]
            .as_array()
            .unwrap()
            .contains(&json!("schema_discovery"))
    );
    assert!(!r.body.to_string().contains(&password));
    // Connection tests use a one-shot connection; the first schema read creates the pool.
    let pools = get(&env, "/api/v1/connector-pools", &w.admin).await;
    assert_eq!(pools.status, StatusCode::OK, "{:?}", pools.body);
    assert_eq!(pools.body["pools"], 0);
    snapshot(&env, &w, a).await;
    let pools = get(&env, "/api/v1/connector-pools", &w.admin).await;
    assert_eq!(pools.body["pools"], 1);
    assert!(
        pools.body["budget_available"].as_u64().unwrap()
            < pools.body["budget_total"].as_u64().unwrap()
    );

    // Rotation: a wrong password is verified and refused; nothing changes.
    let rotate = format!(
        "/api/v1/database-endpoints/{}/credential-profiles/{}/rotate",
        w.endpoint, w.profile
    );
    let r = post(
        &env,
        &rotate,
        json!({"password": "definitely-wrong"}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.body);
    assert_eq!(r.body["code"], "credential_verification_failed");
    // The correct (re-issued) password becomes version 2 and drains pools of version 1.
    let r = post(&env, &rotate, json!({"password": password}), &w.admin).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["verified"], true);
    assert_eq!(r.body["profile"]["current_version"], 2);
    assert_eq!(r.body["pools_drained"], 1);
    let r = get(&env, &format!("/api/v1/connections/{a}"), &w.admin).await;
    assert_eq!(r.body["credential_version"], 2);
    let r = post(
        &env,
        &format!("/api/v1/connections/{a}/test"),
        json!({}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    // Disabling a connection blocks its use.
    let r = env
        .call(
            Method::PATCH,
            &format!("/api/v1/connections/{a}"),
            Some(json!({"active": false})),
            Some(&w.admin),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let r = post(
        &env,
        &format!("/api/v1/connections/{a}/snapshots"),
        json!({}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{:?}", r.body);

    let actions = env.audit_actions(w.org).await;
    for expected in [
        "project.created",
        "environment.created",
        "database.endpoint.registered",
        "database.credential_profile.created",
        "database.credential.rotated",
        "database.logical_database.registered",
        "database.connection.registered",
        "database.connection.updated",
    ] {
        assert!(
            actions.iter().any(|a| a == expected),
            "missing {expected}: {actions:?}"
        );
    }
    let tested: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_database_activity WHERE connection_id = $1 AND category = 'database.connection.tested'",
    )
    .bind(a)
    .fetch_one(&env.owner)
    .await
    .unwrap();
    assert_eq!(tested, 2);
}

// ------------------------------------------------------------------ schema intelligence

#[tokio::test]
#[ignore = "requires the platform test database and customer fixtures"]
async fn snapshots_graph_relationships_and_drift() {
    let env = Env::new().await;
    let dbs = [
        "sn_fixture_tenant_a",
        "sn_fixture_tenant_b",
        "sn_fixture_tenant_c",
    ];
    let w = world(&env, &dbs).await;
    let (a, b, c) = (w.conn(dbs[0]), w.conn(dbs[1]), w.conn(dbs[2]));

    // Tables need a snapshot first.
    let r = get(&env, &format!("/api/v1/connections/{a}/tables"), &w.admin).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.body["code"], "snapshot_required");

    let first = snapshot(&env, &w, a).await;
    assert_eq!(first["changed"], true);
    assert_eq!(first["snapshot"]["version"], 1);
    assert_eq!(first["snapshot"]["database_name"], "sn_fixture_tenant_a");
    // An unchanged catalog does not create a new version.
    let again = snapshot(&env, &w, a).await;
    assert_eq!(again["changed"], false);
    assert_eq!(again["snapshot"]["version"], 1);
    assert_eq!(again["snapshot"]["digest"], first["snapshot"]["digest"]);
    snapshot(&env, &w, b).await;
    snapshot(&env, &w, c).await;

    // Keyset-paginated table list.
    let r = get(
        &env,
        &format!("/api/v1/connections/{a}/tables?schema=shop&limit=2"),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["items"].as_array().unwrap().len(), 2);
    let cursor = r.body["next_cursor"].as_str().unwrap().to_owned();
    let first_names: Vec<String> = r.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    let r = get(
        &env,
        &format!("/api/v1/connections/{a}/tables?schema=shop&limit=50&cursor={cursor}"),
        &w.admin,
    )
    .await;
    let rest: Vec<&Value> = r.body["items"].as_array().unwrap().iter().collect();
    assert_eq!(first_names.len() + rest.len(), 7, "6 tables + 1 view");
    assert!(
        rest.iter()
            .all(|t| !first_names.contains(&t["name"].as_str().unwrap().to_owned()))
    );
    let identity = |name: &str| -> String {
        rest.iter()
            .chain(std::iter::empty())
            .find(|t| t["name"] == name)
            .map(|t| t["row_identity"].as_str().unwrap().to_owned())
            .unwrap_or_default()
    };
    assert_eq!(identity("event_log"), "row_location");
    assert_eq!(identity("order_items"), "key");

    // Table detail: composite primary key, verified dependents.
    let r = get(
        &env,
        &format!("/api/v1/connections/{a}/tables/shop/customers"),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["identity_columns"], json!(["id"]));
    let deps = r.body["referenced_by"].as_array().unwrap();
    assert!(
        deps.iter()
            .any(|e| e["from"]["name"] == "orders" && e["status"] == "verified")
    );
    let r = get(
        &env,
        &format!("/api/v1/connections/{a}/tables/shop/order_items"),
        &w.admin,
    )
    .await;
    assert_eq!(r.body["identity_columns"], json!(["order_id", "line_no"]));

    // Bounded graph traversal with inferred relationships.
    let r = get(
        &env,
        &format!("/api/v1/connections/{a}/graph?schema=shop&table=customers&depth=2"),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let nodes: Vec<&str> = r.body["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["table"]["name"].as_str().unwrap())
        .collect();
    assert!(nodes.contains(&"order_items"), "{nodes:?}");
    let inferred = r.body["edges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["from"]["name"] == "customer_notes")
        .expect("inferred customer_notes edge");
    assert_eq!(inferred["status"], "inferred");
    assert!(inferred["confidence"].as_f64().unwrap() > 0.5);
    let r = get(
        &env,
        &format!("/api/v1/connections/{a}/graph?schema=shop&table=customers&depth=1&max_nodes=2"),
        &w.admin,
    )
    .await;
    assert_eq!(r.body["truncated"], true);
    assert_eq!(r.body["nodes"].as_array().unwrap().len(), 2);

    // Configured relationships are validated against the snapshot and replace the inference.
    let rel = format!("/api/v1/connections/{a}/relationships");
    let r = post(
        &env,
        &rel,
        json!({"from": {"schema": "shop", "name": "customer_notes"}, "columns": ["nope"],
               "to": {"schema": "shop", "name": "customers"}, "referenced_columns": ["id"]}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{:?}", r.body);
    let r = post(
        &env,
        &rel,
        json!({"from": {"schema": "shop", "name": "customer_notes"}, "columns": ["customer_id"],
               "to": {"schema": "shop", "name": "customers"}, "referenced_columns": ["id"], "accepted_inference": true}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let r = get(
        &env,
        &format!("/api/v1/connections/{a}/graph?schema=shop&table=customers&depth=1"),
        &w.admin,
    )
    .await;
    let edge = r.body["edges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["from"]["name"] == "customer_notes")
        .unwrap()
        .clone();
    assert_eq!(edge["status"], "configured");

    // Drift: c matches a; b differs (type, extra column, missing index).
    let r = post(
        &env,
        "/api/v1/schema/drift",
        json!({"baseline_connection_id": a, "target_connection_ids": [b, c]}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let report = |id: Uuid| -> Value {
        r.body["targets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["connection_id"] == id.to_string())
            .unwrap()["report"]
            .clone()
    };
    let rc = report(c);
    assert_eq!(rc["compatible"], true, "{rc}");
    assert!(rc["differences"].as_array().unwrap().is_empty());
    let rb = report(b);
    assert_eq!(rb["compatible"], false, "{rb}");
    let diffs = rb["differences"].as_array().unwrap();
    let kinds: Vec<&str> = diffs.iter().map(|d| d["kind"].as_str().unwrap()).collect();
    for kind in ["type_changed", "extra_column", "index_missing"] {
        assert!(kinds.contains(&kind), "{kinds:?}");
    }
    let breaking = diffs.iter().find(|d| d["kind"] == "type_changed").unwrap();
    assert_eq!(breaking["severity"], "breaking");

    // Accepting the breaking variation makes b compatible.
    let r = post(
        &env,
        "/api/v1/schema/drift/acceptances",
        json!({"baseline_connection_id": a, "target_connection_id": b,
               "difference_key": breaking["key"], "reason": "tenant B stores wider prices"}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let r = post(
        &env,
        "/api/v1/schema/drift",
        json!({"baseline_connection_id": a, "target_connection_ids": [b]}),
        &w.admin,
    )
    .await;
    let rb = &r.body["targets"][0]["report"];
    assert_eq!(rb["compatible"], true, "{rb}");
    assert_eq!(rb["summary"]["accepted"], 1);

    // Version comparison of one connection.
    let r = get(
        &env,
        &format!("/api/v1/connections/{a}/snapshots/compare?from=1&to=1"),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["compatible"], true);
    let r = get(
        &env,
        &format!("/api/v1/connections/{a}/snapshots?limit=10"),
        &w.admin,
    )
    .await;
    assert_eq!(r.body["items"].as_array().unwrap().len(), 1);

    // Schema views are audited as compact activity (no SQL, no rows).
    let viewed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_database_activity WHERE organization_id = $1 AND category = 'database.schema.viewed'",
    )
    .bind(w.org)
    .fetch_one(&env.owner)
    .await
    .unwrap();
    assert!(viewed >= 4);
}

// ------------------------------------------------------------------ Record Explorer and updates

#[tokio::test]
#[ignore = "requires the platform test database and customer fixtures"]
async fn record_explorer_and_safe_single_record_update() {
    let env = Env::new().await;
    let w = world(&env, &["sn_fixture_tenant_a"]).await;
    let a = w.conn("sn_fixture_tenant_a");
    snapshot(&env, &w, a).await;
    let fixture = fixture_pool("sn_fixture_tenant_a").await;

    // Keyset pages.
    let base = format!("/api/v1/connections/{a}/tables/shop/customers");
    let r = get(&env, &format!("{base}/records?limit=10"), &w.admin).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["editable"], true);
    let rows = r.body["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 10);
    assert_eq!(rows[0]["id"], 1);
    let cursor = r.body["next_cursor"].as_str().unwrap().to_owned();
    let r = get(
        &env,
        &format!("{base}/records?limit=10&cursor={cursor}"),
        &w.admin,
    )
    .await;
    assert_eq!(r.body["rows"][0]["id"], 11);
    let r = get(&env, &format!("{base}/records?limit=500"), &w.admin).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = get(
        &env,
        &format!("/api/v1/connections/{a}/tables/shop/event_log/records"),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["editable"], false);
    assert_eq!(r.body["row_identity"], "row_location");

    // Lookup with parents and dependent counts in one call.
    let r = post(
        &env,
        &format!("/api/v1/connections/{a}/tables/shop/orders/records/lookup"),
        json!({"key": {"id": 3}}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["row"]["id"], 3);
    assert_eq!(r.body["parents"][0]["row"]["id"], 4);
    assert!(r.body["dependents"][0]["count"].as_i64().unwrap() >= 1);
    let r = post(
        &env,
        &format!("{base}/records/lookup"),
        json!({"key": {"id": 999_999}}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // Safe single-record update: preview → approve → execute → verify → audit.
    let note = unique("note");
    let preview = post(
        &env,
        &format!("{base}/record-updates"),
        json!({"key": {"id": 3}, "changes": {"note": note}}),
        &w.admin,
    )
    .await;
    assert_eq!(preview.status, StatusCode::CREATED, "{:?}", preview.body);
    assert_eq!(preview.body["status"], "previewed");
    assert_eq!(preview.body["summary"]["ready"], 1);
    assert_eq!(preview.body["summary"]["expected_rows"], 1);
    assert!(
        !preview.body.to_string().contains(&note),
        "values are not echoed"
    );
    let id = uuid(&preview.body["id"]);
    let r = post(
        &env,
        &format!("/api/v1/data-operations/{id}/approve"),
        json!({"preview_digest": "00"}),
        &w.admin,
    )
    .await;
    assert_eq!(r.body["code"], "preview_digest_mismatch");
    let r = env
        .call(
            Method::POST,
            &format!("/api/v1/data-operations/{id}/execute"),
            None,
            Some(&w.admin),
        )
        .await;
    assert!(
        r.status.is_client_error(),
        "execute needs approval and a key"
    );
    let r = run_operation(&env, &w.admin, &preview).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["status"], "completed");
    assert_eq!(r.body["targets"][0]["status"], "succeeded");
    assert_eq!(r.body["summary"]["affected_rows"], 1);
    let stored: String = sqlx::query_scalar("SELECT note FROM shop.customers WHERE id = 3")
        .fetch_one(&fixture)
        .await
        .unwrap();
    assert_eq!(stored, note);
    // A finished operation cannot run again.
    let r = env
        .call_from(
            env.ip,
            Method::POST,
            &format!("/api/v1/data-operations/{id}/execute"),
            None,
            Some(&w.admin),
            Some(&unique("exec")),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);

    // Optimistic concurrency: the row changes between preview and execution.
    let preview = post(
        &env,
        &format!("{base}/record-updates"),
        json!({"key": {"id": 5}, "changes": {"note": unique("mine")}}),
        &w.admin,
    )
    .await;
    sqlx::query("UPDATE shop.customers SET note = $1 WHERE id = 5")
        .bind(unique("theirs"))
        .execute(&fixture)
        .await
        .unwrap();
    let r = run_operation(&env, &w.admin, &preview).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(
        r.body["targets"][0]["status"], "not_applied",
        "{:?}",
        r.body
    );
    assert_eq!(r.body["status"], "failed");

    // Validation: unknown column, NOT NULL, tables without stable identity, views.
    let r = post(
        &env,
        &format!("{base}/record-updates"),
        json!({"key": {"id": 3}, "changes": {"nope": 1}}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{:?}", r.body);
    let r = post(
        &env,
        &format!("{base}/record-updates"),
        json!({"key": {"id": 3}, "changes": {"name": null}}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{:?}", r.body);
    let r = post(
        &env,
        &format!("/api/v1/connections/{a}/tables/shop/event_log/record-updates"),
        json!({"key": {"at": "x"}, "changes": {"message": "x"}}),
        &w.admin,
    )
    .await;
    assert_eq!(r.body["code"], "no_stable_identity", "{:?}", r.body);

    // Primary-key changes need acknowledgement and are blocked by RESTRICT dependents.
    let r = post(
        &env,
        &format!("{base}/record-updates"),
        json!({"key": {"id": 4}, "changes": {"id": 4004}}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{:?}", r.body);
    let r = post(
        &env,
        &format!("{base}/record-updates"),
        json!({"key": {"id": 4}, "changes": {"id": 4004}, "acknowledge_primary_key_change": true}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(r.body["primary_key_change"], true);
    assert_eq!(r.body["summary"]["blocked"], 1);
    assert!(
        r.body["targets"][0]["blocked_reason"]
            .as_str()
            .unwrap()
            .starts_with("referenced_by_dependents")
    );
    assert!(!r.body["warnings"].as_array().unwrap().is_empty());
    // Approving an all-blocked operation is refused.
    let blocked = uuid(&r.body["id"]);
    let r = post(
        &env,
        &format!("/api/v1/data-operations/{blocked}/approve"),
        json!({"preview_digest": r.body["preview_digest"]}),
        &w.admin,
    )
    .await;
    assert_eq!(r.body["code"], "nothing_to_execute");

    // Audit: compact metadata only.
    let rows: Vec<(String, String, Option<i64>)> = sqlx::query_as(
        "SELECT category, result, affected_rows FROM audit_database_activity \
         WHERE connection_id = $1 AND category = 'database.data.updated' ORDER BY occurred_at",
    )
    .bind(a)
    .fetch_all(&env.owner)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0].1, "success");
    assert_eq!(rows[0].2, Some(1));
    assert_eq!(rows[1].1, "failure");
    let spec: Vec<u8> =
        sqlx::query_scalar("SELECT spec_ciphertext FROM data_operations WHERE id = $1")
            .bind(id)
            .fetch_one(&env.owner)
            .await
            .unwrap();
    assert!(!spec.windows(note.len()).any(|w| w == note.as_bytes()));
    let r = get(&env, "/api/v1/data-operations?limit=10", &w.admin).await;
    // Three persisted previews; invalid requests are refused before anything is stored.
    assert_eq!(r.body["items"].as_array().unwrap().len(), 3);
}

// ------------------------------------------------------------------ multi-tenant bulk updates

#[tokio::test]
#[ignore = "requires the platform test database and customer fixtures"]
async fn multi_tenant_bulk_update() {
    let env = Env::new().await;
    let dbs = [
        "sn_fixture_tenant_a",
        "sn_fixture_tenant_b",
        "sn_fixture_tenant_c",
    ];
    let mut w = world(&env, &dbs).await;
    let ids: Vec<Uuid> = dbs.iter().map(|d| w.conn(d)).collect();
    for id in &ids {
        snapshot(&env, &w, *id).await;
    }
    let tag = unique("tag");

    // 25 "eu" customers per tenant, independent transaction per tenant.
    let preview = post(
        &env,
        "/api/v1/data-operations/bulk-updates",
        json!({"connection_ids": ids, "baseline_connection_id": ids[0],
               "table": {"schema": "shop", "name": "customers"},
               "filter": [{"column": "region", "op": "eq", "value": "eu"}],
               "changes": {"tag": tag}, "max_rows_per_target": 100}),
        &w.admin,
    )
    .await;
    assert_eq!(preview.status, StatusCode::CREATED, "{:?}", preview.body);
    assert_eq!(preview.body["kind"], "bulk_update");
    assert_eq!(preview.body["summary"]["ready"], 3, "{:?}", preview.body);
    assert_eq!(preview.body["summary"]["expected_rows"], 75);
    let r = run_operation(&env, &w.admin, &preview).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["status"], "completed");
    assert_eq!(r.body["summary"]["succeeded"], 3);
    assert_eq!(r.body["summary"]["affected_rows"], 75);
    for db in dbs {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM shop.customers WHERE tag = $1")
            .bind(&tag)
            .fetch_one(&fixture_pool(db).await)
            .await
            .unwrap();
        assert_eq!(n, 25, "{db}");
    }
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_database_activity WHERE organization_id = $1 \
           AND category = 'database.data.bulk_updated' AND affected_rows = 25",
    )
    .bind(w.org)
    .fetch_one(&env.owner)
    .await
    .unwrap();
    assert_eq!(events, 3, "one compact event per target");
    // Nothing left to execute or reconcile; successful targets never replay.
    let id = uuid(&preview.body["id"]);
    let r = post(
        &env,
        &format!("/api/v1/data-operations/{id}/reconcile"),
        json!({}),
        &w.admin,
    )
    .await;
    assert_eq!(r.body["code"], "nothing_to_reconcile");

    // Incompatible targets are identified per tenant (b has numeric(12,2) prices).
    let r = post(
        &env,
        "/api/v1/data-operations/bulk-updates",
        json!({"connection_ids": ids, "baseline_connection_id": ids[0],
               "table": {"schema": "shop", "name": "products"},
               "filter": [{"column": "code", "op": "in", "values": ["P1", "P2"]}],
               "changes": {"payload": {"promo": true}}}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(
        r.body["summary"]["ready"], 3,
        "payload column is compatible everywhere"
    );
    let r = post(
        &env,
        "/api/v1/data-operations/bulk-updates",
        json!({"connection_ids": ids, "baseline_connection_id": ids[0],
               "table": {"schema": "shop", "name": "products"},
               "filter": [{"column": "code", "op": "eq", "value": "P1"}],
               "changes": {"price": 9.99}}),
        &w.admin,
    )
    .await;
    assert_eq!(r.body["summary"]["ready"], 2, "{:?}", r.body);
    let blocked: Vec<&Value> = r.body["targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["status"] == "blocked")
        .collect();
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0]["connection_id"], ids[1].to_string());
    assert!(
        blocked[0]["blocked_reason"]
            .as_str()
            .unwrap()
            .starts_with("incompatible_schema")
    );

    // Row bounds per target.
    let r = post(
        &env,
        "/api/v1/data-operations/bulk-updates",
        json!({"connection_ids": ids, "table": {"schema": "shop", "name": "customers"},
               "filter": [{"column": "region", "op": "eq", "value": "eu"}],
               "changes": {"tag": unique("tag")}, "max_rows_per_target": 10}),
        &w.admin,
    )
    .await;
    assert_eq!(r.body["summary"]["blocked"], 3, "{:?}", r.body);

    // Stale metadata blocks a target: a new connection without a snapshot.
    let fresh = connection(&env, &mut w, "sn_fixture_tenant_c", false, "read_write").await;
    let r = post(
        &env,
        "/api/v1/data-operations/bulk-updates",
        json!({"connection_ids": [ids[0], fresh], "table": {"schema": "shop", "name": "customers"},
               "filter": [{"column": "id", "op": "eq", "value": 1}], "changes": {"tag": "x"}}),
        &w.admin,
    )
    .await;
    let fresh_target = r.body["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["connection_id"] == fresh.to_string())
        .unwrap()
        .clone();
    assert_eq!(fresh_target["blocked_reason"], "snapshot_required");

    // Read-only connections are never written.
    let ro = connection(&env, &mut w, "sn_fixture_tenant_c", false, "read_only").await;
    snapshot(&env, &w, ro).await;
    let r = post(
        &env,
        "/api/v1/data-operations/bulk-updates",
        json!({"connection_ids": [ro], "table": {"schema": "shop", "name": "customers"},
               "filter": [{"column": "id", "op": "eq", "value": 1}], "changes": {"tag": "x"}}),
        &w.admin,
    )
    .await;
    assert_eq!(
        r.body["targets"][0]["blocked_reason"],
        "connection_read_only"
    );

    // Validation.
    let r = post(
        &env,
        "/api/v1/data-operations/bulk-updates",
        json!({"connection_ids": ids, "table": {"schema": "shop", "name": "customers"},
               "filter": [], "changes": {"tag": "x"}}),
        &w.admin,
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "unfiltered bulk updates are refused"
    );
    let r = post(
        &env,
        "/api/v1/data-operations/bulk-updates",
        json!({"connection_ids": ids, "table": {"schema": "shop", "name": "customers"},
               "filter": [{"column": "region", "op": "eq", "value": "eu"}], "changes": {"id": 1}}),
        &w.admin,
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "identity columns only per record"
    );
}

// ------------------------------------------------------------------ authorization and isolation

#[tokio::test]
#[ignore = "requires the platform test database and customer fixtures"]
async fn authorization_scopes_and_tenant_isolation() {
    let env = Env::new().await;
    let mut w = world(&env, &["sn_fixture_tenant_a", "sn_fixture_tenant_b"]).await;
    let (a, b) = (w.conn("sn_fixture_tenant_a"), w.conn("sn_fixture_tenant_b"));
    let prod = connection(&env, &mut w, "sn_fixture_tenant_c", true, "read_write").await;
    for id in [a, b, prod] {
        snapshot(&env, &w, id).await;
    }

    // Unauthenticated.
    let r = env
        .call(Method::GET, "/api/v1/connections", None, None)
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    // Another organization cannot see or touch these resources (no existence leak).
    let (sa, _) = env.super_admin().await;
    let (_, other, _) = env.organization(&sa).await;
    for path in [
        format!("/api/v1/connections/{a}"),
        format!("/api/v1/connections/{a}/tables"),
        format!("/api/v1/connections/{a}/tables/shop/customers/records"),
    ] {
        let r = get(&env, &path, &other).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}: {:?}", r.body);
    }
    let r = get(&env, "/api/v1/connections", &other).await;
    assert_eq!(r.body["items"], json!([]));
    let r = post(
        &env,
        "/api/v1/data-operations/bulk-updates",
        json!({"connection_ids": [a], "table": {"schema": "shop", "name": "customers"},
               "filter": [{"column": "id", "op": "eq", "value": 1}], "changes": {"tag": "x"}}),
        &other,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{:?}", r.body);
    let r = post(
        &env,
        "/api/v1/schema/drift",
        json!({"baseline_connection_id": a, "target_connection_ids": [b]}),
        &other,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{:?}", r.body);
    // The Super Admin has no customer-database access at all.
    let r = get(&env, "/api/v1/connections", &sa).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.body);
    let r = get(&env, &format!("/api/v1/connections/{a}"), &sa).await;
    assert!(r.status == StatusCode::FORBIDDEN || r.status == StatusCode::NOT_FOUND);

    // A developer with no grants sees nothing.
    let (dev_id, dev) = developer(&env, &w).await;
    let r = get(&env, "/api/v1/connections", &dev).await;
    assert_eq!(r.body["items"], json!([]));
    let r = get(&env, &format!("/api/v1/connections/{a}"), &dev).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // Read access to connection a only: siblings stay invisible.
    grant(
        &env,
        &w,
        dev_id,
        "DATABASE_READ",
        json!({"type": "connection", "id": a}),
    )
    .await;
    let r = get(&env, "/api/v1/connections", &dev).await;
    let visible: Vec<&str> = r.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(visible, vec![a.to_string().as_str()]);
    let r = get(
        &env,
        &format!("/api/v1/connections/{a}/tables/shop/customers/records?limit=1"),
        &dev,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let r = get(
        &env,
        &format!("/api/v1/connections/{b}/tables/shop/customers/records?limit=1"),
        &dev,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // Read access does not allow writes or administration.
    let r = post(
        &env,
        &format!("/api/v1/connections/{a}/tables/shop/customers/record-updates"),
        json!({"key": {"id": 1}, "changes": {"note": "x"}}),
        &dev,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.body);
    let r = post(
        &env,
        &format!("/api/v1/connections/{a}/snapshots"),
        json!({}),
        &dev,
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "schema.read may refresh: {:?}",
        r.body
    );
    let r = post(
        &env,
        "/api/v1/database-endpoints",
        json!({"name": "x", "engine": "postgresql", "host": "localhost", "port": 5432, "tls_mode": "prefer"}),
        &dev,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Write access scoped to the staging environment; production needs PRODUCTION_WRITE.
    grant(
        &env,
        &w,
        dev_id,
        "DATABASE_WRITE",
        json!({"type": "environment", "id": w.staging}),
    )
    .await;
    let r = post(
        &env,
        &format!("/api/v1/connections/{a}/tables/shop/customers/record-updates"),
        json!({"key": {"id": 7}, "changes": {"note": unique("dev")}}),
        &dev,
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let dev_op = uuid(&r.body["id"]);
    // Operations are private to their creator (and Organization Admins).
    let (_, dev2) = developer(&env, &w).await;
    let r = get(&env, &format!("/api/v1/data-operations/{dev_op}"), &dev2).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = get(&env, &format!("/api/v1/data-operations/{dev_op}"), &w.admin).await;
    assert_eq!(r.status, StatusCode::OK);

    grant(
        &env,
        &w,
        dev_id,
        "DATABASE_WRITE",
        json!({"type": "project", "id": w.project}),
    )
    .await;
    let r = post(
        &env,
        &format!("/api/v1/connections/{prod}/tables/shop/customers/record-updates"),
        json!({"key": {"id": 7}, "changes": {"note": "x"}}),
        &dev,
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "production needs PRODUCTION_WRITE: {:?}",
        r.body
    );
    grant(
        &env,
        &w,
        dev_id,
        "PRODUCTION_WRITE",
        json!({"type": "connection", "id": prod}),
    )
    .await;
    let r = post(
        &env,
        &format!("/api/v1/connections/{prod}/tables/shop/customers/record-updates"),
        json!({"key": {"id": 7}, "changes": {"note": unique("prod")}}),
        &dev,
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);

    // Bulk updates need the BULK_UPDATE bundle on every target.
    let bulk = json!({"connection_ids": [a, b], "table": {"schema": "shop", "name": "customers"},
                      "filter": [{"column": "id", "op": "eq", "value": 2}], "changes": {"tag": "x"}});
    let r = post(
        &env,
        "/api/v1/data-operations/bulk-updates",
        bulk.clone(),
        &dev,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.body);
    grant(
        &env,
        &w,
        dev_id,
        "BULK_UPDATE",
        json!({"type": "connection", "id": a}),
    )
    .await;
    let r = post(
        &env,
        "/api/v1/data-operations/bulk-updates",
        bulk.clone(),
        &dev,
    )
    .await;
    assert!(
        r.status == StatusCode::FORBIDDEN || r.status == StatusCode::NOT_FOUND,
        "every target is authorized independently: {:?}",
        r.body
    );
    grant(
        &env,
        &w,
        dev_id,
        "BULK_UPDATE",
        json!({"type": "environment", "id": w.staging}),
    )
    .await;
    let r = post(&env, "/api/v1/data-operations/bulk-updates", bulk, &dev).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);

    // Grant scopes must exist inside the organization.
    let r = post(
        &env,
        &format!("/api/v1/organization/members/{dev_id}/grants"),
        json!({"bundle": "DATABASE_READ", "scope": {"type": "connection", "id": Uuid::now_v7()}}),
        &w.admin,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
}

// ------------------------------------------------------------------ benchmark

#[tokio::test]
#[ignore = "requires the platform test database and customer fixtures"]
async fn discovery_and_graph_benchmark() {
    let env = Env::new().await;
    let w = world(&env, &["sn_fixture_bench"]).await;
    let bench = w.conn("sn_fixture_bench");

    let started = Instant::now();
    let r = snapshot(&env, &w, bench).await;
    let discovery = started.elapsed();
    assert_eq!(r["snapshot"]["object_count"], 2000);
    assert_eq!(r["snapshot"]["relationship_count"], 1999);
    assert_eq!(r["snapshot"]["truncated"], false);

    // First read builds the graph (cache miss); later reads are served from the cache.
    let started = Instant::now();
    let r = get(
        &env,
        &format!("/api/v1/connections/{bench}/graph?schema=bench&table=t1&depth=4&max_nodes=200"),
        &w.admin,
    )
    .await;
    let cold = started.elapsed();
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    // Binary tree: 1 + 2 + 4 + 8 + 16 nodes within four hops of t1.
    assert_eq!(r.body["nodes"].as_array().unwrap().len(), 31);
    let mut warm = std::time::Duration::ZERO;
    for _ in 0..20 {
        let started = Instant::now();
        let r = get(
            &env,
            &format!(
                "/api/v1/connections/{bench}/graph?schema=bench&table=t1000&depth=4&max_nodes=200"
            ),
            &w.admin,
        )
        .await;
        warm += started.elapsed();
        assert_eq!(r.status, StatusCode::OK);
    }
    let started = Instant::now();
    let mut cursor: Option<String> = None;
    let mut tables = 0;
    loop {
        let path = match &cursor {
            Some(c) => format!("/api/v1/connections/{bench}/tables?limit=200&cursor={c}"),
            None => format!("/api/v1/connections/{bench}/tables?limit=200"),
        };
        let r = get(&env, &path, &w.admin).await;
        tables += r.body["items"].as_array().unwrap().len();
        match r.body["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_owned()),
            None => break,
        }
    }
    let listing = started.elapsed();
    assert_eq!(tables, 2000);
    let rescan = Instant::now();
    let r = snapshot(&env, &w, bench).await;
    let rediscovery = rescan.elapsed();
    assert_eq!(r["changed"], false);

    eprintln!(
        "BENCHMARK 2000 tables / 1999 FKs: discovery+store {discovery:?}; unchanged re-discovery {rediscovery:?}; \
         graph cold {cold:?}; graph warm avg {:?}; list all tables (10 pages) {listing:?}",
        warm / 20
    );
    assert!(discovery.as_secs() < 30, "discovery took {discovery:?}");
    assert!(
        (warm / 20).as_millis() < 200,
        "warm graph traversal took {:?}",
        warm / 20
    );
}
