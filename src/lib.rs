//! StackNerve backend: a modular monolith.
//!
//! Module layout (see `docs/backend-architecture.md`):
//! - [`config`]: typed, validated configuration from the environment / `.env`.
//! - [`telemetry`]: local diagnostic logging.
//! - [`db`]: platform database pool, connectivity checks and explicit migrations.
//! - [`state`]: shared application state.
//! - [`http`]: router, middleware and server.
//! - [`error`]: HTTP error conventions (RFC 9457 problem details).
//! - [`app`]: bootstrap wiring for the binaries.
//! - Phase 2: [`identity`], [`organizations`], [`authorization`], [`audit`].
//! - Phase 3: [`projects`], [`connections`], [`connectors`] (capability-based engine adapters
//!   and customer pools), [`schema`] (metadata model, graph, drift), [`catalog`] (snapshots),
//!   [`data`] (Record Explorer and safe data operations).

pub mod app;
pub mod audit;
pub mod authorization;
pub mod catalog;
pub mod clock;
pub mod config;
pub mod connections;
pub mod connectors;
pub mod data;
pub mod db;
pub mod error;
pub mod http;
pub mod identity;
pub mod net;
pub mod organizations;
pub mod projects;
pub mod schema;
pub mod security;
pub mod shutdown;
pub mod state;
pub mod telemetry;
