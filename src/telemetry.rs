//! Local diagnostic logging via `tracing`.
//!
//! Human-readable, structured (key=value) output to stdout. ANSI colours are disabled
//! automatically when stdout is not a terminal (e.g. when piped to `Tee-Object`), so captured
//! log files stay clean. No request/response bodies or query parameters are ever logged.

use std::io::IsTerminal;

use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt;
use tracing_subscriber::util::TryInitError;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Debug, thiserror::Error)]
pub enum TelemetryError {
    #[error("invalid log filter: {0}")]
    Filter(#[from] tracing_subscriber::filter::ParseError),
    #[error("failed to install the global log subscriber: {0}")]
    Init(#[from] TryInitError),
}

/// Install the global subscriber. Call once per process, after configuration is loaded.
pub fn init(filter: &str) -> Result<(), TelemetryError> {
    let filter: EnvFilter = EnvFilter::try_new(filter)?;
    let ansi: bool = std::io::stdout().is_terminal();
    tracing_subscriber::registry()
        .with(filter)
        .with(fmt::layer().with_target(true).with_ansi(ansi))
        .try_init()?;
    Ok(())
}
