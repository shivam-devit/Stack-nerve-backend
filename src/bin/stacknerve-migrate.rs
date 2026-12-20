//! Explicit platform database migration command. Never run implicitly by the API server.

use std::process::ExitCode;

use stacknerve::app;
use stacknerve::config::{Config, ConfigProfile};
use stacknerve::db::MigrationError;

#[tokio::main]
async fn main() -> ExitCode {
    let config: Config = match app::bootstrap(ConfigProfile::Migrator) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };

    match app::run_migrations(config).await {
        Ok(report) => {
            for (version, description) in &report.applied {
                tracing::info!(version, description = %description, "migration applied");
            }
            tracing::info!(
                applied = report.applied.len(),
                known = report.known,
                "migrations complete; database schema is up to date"
            );
            ExitCode::SUCCESS
        }
        Err(MigrationError::Database(error)) => {
            tracing::error!(
                kind = error.kind(),
                error = %error,
                "migration aborted: cannot use the platform database"
            );
            ExitCode::FAILURE
        }
        Err(error @ MigrationError::Migrate(_)) => {
            tracing::error!(%error, "migration failed; no further migrations applied");
            ExitCode::FAILURE
        }
    }
}
