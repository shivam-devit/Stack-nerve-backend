//! StackNerve backend: Phase 1 foundation and Phase 2 identity, organizations, RBAC and audit.
//!
//! Module layout (see `docs/backend-architecture.md`):
//! - [`config`]: typed, validated configuration from the environment / `.env`.
//! - [`telemetry`]: local diagnostic logging.
//! - [`db`]: platform database pool, connectivity checks and explicit migrations.
//! - [`state`]: shared application state.
//! - [`http`]: router, middleware and server.
//! - [`error`]: HTTP error conventions (RFC 9457 problem details).
//! - [`app`]: bootstrap wiring for the binaries.

pub mod app;
pub mod audit;
pub mod authorization;
pub mod clock;
pub mod config;
pub mod db;
pub mod error;
pub mod http;
pub mod identity;
pub mod net;
pub mod organizations;
pub mod security;
pub mod shutdown;
pub mod state;
pub mod telemetry;
