//! Phase 3 handlers: projects, environments, database endpoints, credentials, connections,
//! schema snapshots, relationship graph, drift, Record Explorer and safe data operations.
//! Translation only: all authorization happens in the use cases.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use super::auth::Items;
use super::extract::{Auth, Body, IdempotencyHeader, P, Q};
use crate::catalog::{
    self, ConfiguredRelationship, DriftResult, NewRelationship, RefreshResult, SnapshotSummary,
    TablePage,
};
use crate::connections::AccessMode;
use crate::connections::registry::{
    self, ConnectionChanges, ConnectionView, CredentialProfile, Endpoint, LogicalDatabase,
    NewConnection, NewCredentialProfile, NewEndpoint, RotationResult,
};
use crate::connectors::pools::PoolStats;
use crate::connectors::{DiscoveredDatabase, Engine, ServerInfo, TlsMode};
use crate::data::operations::{
    self, BulkUpdateInput, FilterInput, OperationListItem, OperationView, RecordUpdateInput,
};
use crate::data::records::{self, RecordLookup, RecordPage};
use crate::error::ApiError;
use crate::organizations::{IdempotencyKey, Page, PageRequest};
use crate::projects::{self, Environment, Project};
use crate::schema::drift::DriftReport;
use crate::schema::graph::Neighborhood;
use crate::schema::model::TableRef;
use crate::state::AppState;

type Created<T> = Result<(StatusCode, Json<T>), ApiError>;

fn idempotency(key: Option<String>) -> Result<IdempotencyKey, ApiError> {
    IdempotencyKey::parse(key.as_deref())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageQuery {
    limit: Option<u32>,
    cursor: Option<String>,
}

// ----------------------------------------------------------------- projects / environments

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateProjectRequest {
    slug: String,
    name: String,
}

pub async fn create_project(
    State(state): State<AppState>,
    auth: Auth,
    IdempotencyHeader(key): IdempotencyHeader,
    Body(req): Body<CreateProjectRequest>,
) -> Created<Project> {
    let key: IdempotencyKey = idempotency(key)?;
    let p = projects::create_project(
        &state,
        &auth.session.principal,
        &auth.ctx,
        &key,
        &req.slug,
        &req.name,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(p)))
}

pub async fn list_projects(
    State(state): State<AppState>,
    auth: Auth,
) -> Result<Json<Items<Project>>, ApiError> {
    let items: Vec<Project> = projects::list_projects(&state, &auth.session.principal).await?;
    Ok(Json(Items { items }))
}

#[derive(Debug, Deserialize)]
pub struct ProjectPath {
    project_id: Uuid,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateEnvironmentRequest {
    slug: String,
    name: String,
    #[serde(default)]
    is_production: bool,
}

pub async fn create_environment(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<ProjectPath>,
    IdempotencyHeader(key): IdempotencyHeader,
    Body(req): Body<CreateEnvironmentRequest>,
) -> Created<Environment> {
    let key: IdempotencyKey = idempotency(key)?;
    let e = projects::create_environment(
        &state,
        &auth.session.principal,
        &auth.ctx,
        &key,
        path.project_id,
        &req.slug,
        &req.name,
        req.is_production,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(e)))
}

pub async fn list_environments(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<ProjectPath>,
) -> Result<Json<Items<Environment>>, ApiError> {
    let items: Vec<Environment> =
        projects::list_environments(&state, &auth.session.principal, path.project_id).await?;
    Ok(Json(Items { items }))
}

// ----------------------------------------------------------------- endpoints / credentials

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateEndpointRequest {
    name: String,
    engine: Engine,
    host: String,
    port: u16,
    tls_mode: TlsMode,
}

pub async fn create_endpoint(
    State(state): State<AppState>,
    auth: Auth,
    IdempotencyHeader(key): IdempotencyHeader,
    Body(req): Body<CreateEndpointRequest>,
) -> Created<Endpoint> {
    let key: IdempotencyKey = idempotency(key)?;
    let input = NewEndpoint {
        name: &req.name,
        engine: req.engine,
        host: &req.host,
        port: req.port,
        tls_mode: req.tls_mode,
    };
    let e =
        registry::create_endpoint(&state, &auth.session.principal, &auth.ctx, &key, input).await?;
    Ok((StatusCode::CREATED, Json(e)))
}

pub async fn list_endpoints(
    State(state): State<AppState>,
    auth: Auth,
) -> Result<Json<Items<Endpoint>>, ApiError> {
    let items: Vec<Endpoint> = registry::list_endpoints(&state, &auth.session.principal).await?;
    Ok(Json(Items { items }))
}

#[derive(Debug, Deserialize)]
pub struct EndpointPath {
    endpoint_id: Uuid,
}

#[derive(Debug, Deserialize)]
pub struct ProfilePath {
    endpoint_id: Uuid,
    profile_id: Uuid,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateProfileRequest {
    name: String,
    username: String,
    password: SecretString,
}

pub async fn create_credential_profile(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<EndpointPath>,
    IdempotencyHeader(key): IdempotencyHeader,
    Body(req): Body<CreateProfileRequest>,
) -> Created<CredentialProfile> {
    let key: IdempotencyKey = idempotency(key)?;
    let input = NewCredentialProfile {
        endpoint_id: path.endpoint_id,
        name: &req.name,
        username: &req.username,
        password: &req.password,
    };
    let p = registry::create_credential_profile(
        &state,
        &auth.session.principal,
        &auth.ctx,
        &key,
        input,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(p)))
}

pub async fn list_credential_profiles(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<EndpointPath>,
) -> Result<Json<Items<CredentialProfile>>, ApiError> {
    let items =
        registry::list_credential_profiles(&state, &auth.session.principal, path.endpoint_id)
            .await?;
    Ok(Json(Items { items }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateRequest {
    password: SecretString,
}

pub async fn rotate_credential(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<ProfilePath>,
    IdempotencyHeader(key): IdempotencyHeader,
    Body(req): Body<RotateRequest>,
) -> Result<Json<RotationResult>, ApiError> {
    let key: IdempotencyKey = idempotency(key)?;
    registry::rotate_credential(
        &state,
        &auth.session.principal,
        &auth.ctx,
        &key,
        path.endpoint_id,
        path.profile_id,
        &req.password,
    )
    .await
    .map(Json)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDatabaseRequest {
    database_name: String,
}

pub async fn create_logical_database(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<EndpointPath>,
    IdempotencyHeader(key): IdempotencyHeader,
    Body(req): Body<CreateDatabaseRequest>,
) -> Created<LogicalDatabase> {
    let key: IdempotencyKey = idempotency(key)?;
    let d = registry::create_logical_database(
        &state,
        &auth.session.principal,
        &auth.ctx,
        &key,
        path.endpoint_id,
        &req.database_name,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(d)))
}

pub async fn list_logical_databases(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<EndpointPath>,
) -> Result<Json<Items<LogicalDatabase>>, ApiError> {
    let items =
        registry::list_logical_databases(&state, &auth.session.principal, path.endpoint_id).await?;
    Ok(Json(Items { items }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverRequest {
    credential_profile_id: Uuid,
    #[serde(default = "default_maintenance_database")]
    maintenance_database: String,
}

fn default_maintenance_database() -> String {
    "postgres".to_owned()
}

pub async fn discover_databases(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<EndpointPath>,
    Body(req): Body<DiscoverRequest>,
) -> Result<Json<Items<DiscoveredDatabase>>, ApiError> {
    let items = registry::discover_databases(
        &state,
        &auth.session.principal,
        path.endpoint_id,
        req.credential_profile_id,
        &req.maintenance_database,
    )
    .await?;
    Ok(Json(Items { items }))
}

// ----------------------------------------------------------------- connections

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateConnectionRequest {
    name: String,
    environment_id: Uuid,
    logical_database_id: Uuid,
    credential_profile_id: Uuid,
    access_mode: AccessMode,
}

pub async fn create_connection(
    State(state): State<AppState>,
    auth: Auth,
    IdempotencyHeader(key): IdempotencyHeader,
    Body(req): Body<CreateConnectionRequest>,
) -> Created<ConnectionView> {
    let key: IdempotencyKey = idempotency(key)?;
    let input = NewConnection {
        name: &req.name,
        environment_id: req.environment_id,
        logical_database_id: req.logical_database_id,
        credential_profile_id: req.credential_profile_id,
        access_mode: req.access_mode,
    };
    let c = registry::create_connection(&state, &auth.session.principal, &auth.ctx, &key, input)
        .await?;
    Ok((StatusCode::CREATED, Json(c)))
}

pub async fn list_connections(
    State(state): State<AppState>,
    auth: Auth,
) -> Result<Json<Items<ConnectionView>>, ApiError> {
    let items = registry::list_connections(&state, &auth.session.principal).await?;
    Ok(Json(Items { items }))
}

#[derive(Debug, Deserialize)]
pub struct ConnectionPath {
    connection_id: Uuid,
}

pub async fn get_connection(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<ConnectionPath>,
) -> Result<Json<ConnectionView>, ApiError> {
    registry::get_connection(&state, &auth.session.principal, path.connection_id)
        .await
        .map(Json)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateConnectionRequest {
    access_mode: Option<AccessMode>,
    active: Option<bool>,
    credential_profile_id: Option<Uuid>,
}

pub async fn update_connection(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<ConnectionPath>,
    Body(req): Body<UpdateConnectionRequest>,
) -> Result<Json<ConnectionView>, ApiError> {
    let changes = ConnectionChanges {
        access_mode: req.access_mode,
        active: req.active,
        credential_profile_id: req.credential_profile_id,
    };
    registry::update_connection(
        &state,
        &auth.session.principal,
        &auth.ctx,
        path.connection_id,
        changes,
    )
    .await
    .map(Json)
}

pub async fn test_connection(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<ConnectionPath>,
) -> Result<Json<ServerInfo>, ApiError> {
    registry::test_connection(
        &state,
        &auth.session.principal,
        &auth.ctx,
        path.connection_id,
    )
    .await
    .map(Json)
}

pub async fn pool_stats(
    State(state): State<AppState>,
    auth: Auth,
) -> Result<Json<PoolStats>, ApiError> {
    registry::pool_stats(&state, &auth.session.principal).map(Json)
}

// ----------------------------------------------------------------- schema

pub async fn refresh_snapshot(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<ConnectionPath>,
) -> Result<(StatusCode, Json<RefreshResult>), ApiError> {
    let r = catalog::refresh(
        &state,
        &auth.session.principal,
        &auth.ctx,
        path.connection_id,
    )
    .await?;
    let status: StatusCode = if r.changed {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(r)))
}

pub async fn list_snapshots(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<ConnectionPath>,
    Q(q): Q<PageQuery>,
) -> Result<Json<Page<SnapshotSummary>>, ApiError> {
    let page: PageRequest = PageRequest::parse(q.cursor.as_deref(), q.limit)?;
    catalog::list_snapshots(&state, &auth.session.principal, path.connection_id, page)
        .await
        .map(Json)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompareQuery {
    from: i32,
    to: i32,
}

pub async fn compare_snapshots(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<ConnectionPath>,
    Q(q): Q<CompareQuery>,
) -> Result<Json<DriftReport>, ApiError> {
    catalog::compare_versions(
        &state,
        &auth.session.principal,
        path.connection_id,
        q.from,
        q.to,
    )
    .await
    .map(Json)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TablesQuery {
    schema: Option<String>,
    limit: Option<u32>,
    cursor: Option<String>,
}

pub async fn list_tables(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<ConnectionPath>,
    Q(q): Q<TablesQuery>,
) -> Result<Json<TablePage>, ApiError> {
    catalog::list_tables(
        &state,
        &auth.session.principal,
        path.connection_id,
        q.schema.as_deref(),
        q.cursor.as_deref(),
        q.limit,
    )
    .await
    .map(Json)
}

#[derive(Debug, Deserialize)]
pub struct TablePath {
    connection_id: Uuid,
    schema: String,
    table: String,
}

impl TablePath {
    fn table_ref(&self) -> TableRef {
        TableRef {
            schema: self.schema.clone(),
            name: self.table.clone(),
        }
    }
}

pub async fn get_table(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<TablePath>,
) -> Result<Json<Value>, ApiError> {
    catalog::table_detail(
        &state,
        &auth.session.principal,
        path.connection_id,
        &path.table_ref(),
    )
    .await
    .map(Json)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphQuery {
    schema: String,
    table: String,
    depth: Option<u8>,
    max_nodes: Option<usize>,
}

pub async fn graph(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<ConnectionPath>,
    Q(q): Q<GraphQuery>,
) -> Result<Json<Neighborhood>, ApiError> {
    let root: TableRef = TableRef {
        schema: q.schema,
        name: q.table,
    };
    catalog::graph(
        &state,
        &auth.session.principal,
        path.connection_id,
        &root,
        q.depth.unwrap_or(2),
        q.max_nodes.unwrap_or(100),
    )
    .await
    .map(Json)
}

pub async fn list_relationships(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<ConnectionPath>,
) -> Result<Json<Items<ConfiguredRelationship>>, ApiError> {
    let items =
        catalog::list_relationships(&state, &auth.session.principal, path.connection_id).await?;
    Ok(Json(Items { items }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelationshipRequest {
    from: TableRef,
    columns: Vec<String>,
    to: TableRef,
    referenced_columns: Vec<String>,
    #[serde(default)]
    accepted_inference: bool,
}

pub async fn configure_relationship(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<ConnectionPath>,
    Body(req): Body<RelationshipRequest>,
) -> Created<ConfiguredRelationship> {
    let input = NewRelationship {
        from: req.from,
        columns: req.columns,
        to: req.to,
        referenced_columns: req.referenced_columns,
        accepted_inference: req.accepted_inference,
    };
    let r = catalog::configure_relationship(
        &state,
        &auth.session.principal,
        &auth.ctx,
        path.connection_id,
        input,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(r)))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriftRequest {
    baseline_connection_id: Uuid,
    target_connection_ids: Vec<Uuid>,
}

pub async fn drift(
    State(state): State<AppState>,
    auth: Auth,
    Body(req): Body<DriftRequest>,
) -> Result<Json<DriftResult>, ApiError> {
    catalog::drift(
        &state,
        &auth.session.principal,
        req.baseline_connection_id,
        &req.target_connection_ids,
    )
    .await
    .map(Json)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptDriftRequest {
    baseline_connection_id: Uuid,
    target_connection_id: Uuid,
    difference_key: String,
    reason: String,
}

pub async fn accept_drift(
    State(state): State<AppState>,
    auth: Auth,
    Body(req): Body<AcceptDriftRequest>,
) -> Result<StatusCode, ApiError> {
    catalog::accept_drift(
        &state,
        &auth.session.principal,
        &auth.ctx,
        req.baseline_connection_id,
        req.target_connection_id,
        &req.difference_key,
        &req.reason,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ----------------------------------------------------------------- records

pub async fn browse_records(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<TablePath>,
    Q(q): Q<PageQuery>,
) -> Result<Json<RecordPage>, ApiError> {
    records::browse(
        &state,
        &auth.session.principal,
        &auth.ctx,
        path.connection_id,
        &path.table_ref(),
        q.cursor.as_deref(),
        q.limit,
    )
    .await
    .map(Json)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LookupRequest {
    key: BTreeMap<String, Value>,
}

pub async fn lookup_record(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<TablePath>,
    Body(req): Body<LookupRequest>,
) -> Result<Json<RecordLookup>, ApiError> {
    records::lookup(
        &state,
        &auth.session.principal,
        &auth.ctx,
        path.connection_id,
        &path.table_ref(),
        &req.key,
    )
    .await
    .map(Json)
}

// ----------------------------------------------------------------- data operations

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordUpdateRequest {
    key: BTreeMap<String, Value>,
    changes: BTreeMap<String, Value>,
    #[serde(default)]
    acknowledge_primary_key_change: bool,
}

pub async fn preview_record_update(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<TablePath>,
    Body(req): Body<RecordUpdateRequest>,
) -> Created<OperationView> {
    let table: TableRef = path.table_ref();
    let input = RecordUpdateInput {
        table,
        key: req.key,
        changes: req.changes,
        acknowledge_primary_key_change: req.acknowledge_primary_key_change,
    };
    let v = operations::preview_record_update(
        &state,
        &auth.session.principal,
        &auth.ctx,
        path.connection_id,
        input,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(v)))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BulkUpdateRequest {
    connection_ids: Vec<Uuid>,
    baseline_connection_id: Option<Uuid>,
    table: TableRef,
    filter: Vec<FilterInput>,
    changes: BTreeMap<String, Value>,
    max_rows_per_target: Option<i64>,
}

pub async fn preview_bulk_update(
    State(state): State<AppState>,
    auth: Auth,
    Body(req): Body<BulkUpdateRequest>,
) -> Created<OperationView> {
    let input = BulkUpdateInput {
        connection_ids: req.connection_ids,
        baseline_connection_id: req.baseline_connection_id,
        table: req.table,
        filter: req.filter,
        changes: req.changes,
        max_rows_per_target: req.max_rows_per_target,
    };
    let v =
        operations::preview_bulk_update(&state, &auth.session.principal, &auth.ctx, input).await?;
    Ok((StatusCode::CREATED, Json(v)))
}

pub async fn list_operations(
    State(state): State<AppState>,
    auth: Auth,
    Q(q): Q<PageQuery>,
) -> Result<Json<Page<OperationListItem>>, ApiError> {
    let page: PageRequest = PageRequest::parse(q.cursor.as_deref(), q.limit)?;
    operations::list_operations(&state, &auth.session.principal, page)
        .await
        .map(Json)
}

#[derive(Debug, Deserialize)]
pub struct OperationPath {
    operation_id: Uuid,
}

pub async fn get_operation(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<OperationPath>,
) -> Result<Json<OperationView>, ApiError> {
    operations::get_operation(&state, &auth.session.principal, path.operation_id)
        .await
        .map(Json)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveRequest {
    preview_digest: String,
}

pub async fn approve_operation(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<OperationPath>,
    Body(req): Body<ApproveRequest>,
) -> Result<Json<OperationView>, ApiError> {
    operations::approve(
        &state,
        &auth.session.principal,
        &auth.ctx,
        path.operation_id,
        &req.preview_digest,
    )
    .await
    .map(Json)
}

pub async fn execute_operation(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<OperationPath>,
    IdempotencyHeader(key): IdempotencyHeader,
) -> Result<Json<OperationView>, ApiError> {
    let key: IdempotencyKey = idempotency(key)?;
    operations::execute(
        &state,
        &auth.session.principal,
        &auth.ctx,
        &key,
        path.operation_id,
    )
    .await
    .map(Json)
}

pub async fn reconcile_operation(
    State(state): State<AppState>,
    auth: Auth,
    P(path): P<OperationPath>,
) -> Result<Json<OperationView>, ApiError> {
    operations::reconcile(&state, &auth.session.principal, path.operation_id)
        .await
        .map(Json)
}
