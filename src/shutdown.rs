//! Process shutdown signals.

/// Completes when the process is asked to stop: Ctrl+C on all platforms,
/// SIGTERM on Unix, Ctrl+Break / console close on Windows.
pub async fn signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "failed to listen for Ctrl+C; use another stop signal");
            std::future::pending::<()>().await;
        }
    };

    tokio::select! {
        () = ctrl_c => tracing::info!(signal = "ctrl_c", "shutdown signal received"),
        () = platform_signal() => {},
    }
}

#[cfg(unix)]
async fn platform_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut sigterm) => {
            sigterm.recv().await;
            tracing::info!(signal = "sigterm", "shutdown signal received");
        }
        Err(error) => {
            tracing::error!(%error, "failed to listen for SIGTERM");
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(windows)]
async fn platform_signal() {
    use tokio::signal::windows::{ctrl_break, ctrl_close};
    match (ctrl_break(), ctrl_close()) {
        (Ok(mut brk), Ok(mut close)) => {
            tokio::select! {
                _ = brk.recv() => tracing::info!(signal = "ctrl_break", "shutdown signal received"),
                _ = close.recv() => tracing::info!(signal = "ctrl_close", "shutdown signal received"),
            }
        }
        (Err(error), _) | (_, Err(error)) => {
            tracing::error!(%error, "failed to listen for Windows console signals");
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(not(any(unix, windows)))]
async fn platform_signal() {
    std::future::pending::<()>().await;
}
