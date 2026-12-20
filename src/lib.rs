//! StackNerve backend — Phase 1 foundation.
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
pub mod config;
pub mod db;
pub mod error;
pub mod http;
pub mod shutdown;
pub mod state;
pub mod telemetry;
