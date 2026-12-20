//! StackNerve API server.

use std::process::ExitCode;

use stacknerve::app;
use stacknerve::config::{Config, ConfigProfile};

#[tokio::main]
async fn main() -> ExitCode {
    let config: Config = match app::bootstrap(ConfigProfile::Api) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    match app::run_api(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "stacknerve-api terminated with an error");
            ExitCode::FAILURE
        }
    }
}
