//! Local operator commands (run with the migration/owner role from `.env`):
//!
//!   stacknerve-admin bootstrap-super-admin --username <name> --display-name <text> [--reissue]
//!   stacknerve-admin audit-verify
//!   stacknerve-admin audit-checkpoint [--settle-seconds <n>]
//!
//! The temporary password from `bootstrap-super-admin` is printed once to the terminal and
//! never logged. Do not redirect this command's output to a file.

use std::process::ExitCode;
use std::time::Duration;

use secrecy::ExposeSecret;
use sqlx::PgPool;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use stacknerve::app;
use stacknerve::audit::{PlatformAuditScope, activity, chain};
use stacknerve::clock::{Clock, SystemClock};
use stacknerve::config::{Config, ConfigProfile};
use stacknerve::db::{self, PoolPurpose};
use stacknerve::identity::bootstrap::{self, BootstrapCredential};
use stacknerve::security::password::PasswordHasher;

const USAGE: &str = "usage:
  stacknerve-admin bootstrap-super-admin --username <name> --display-name <text> [--reissue]
  stacknerve-admin audit-verify
  stacknerve-admin audit-checkpoint [--settle-seconds <n>]";

#[derive(Debug)]
enum Command {
    Bootstrap {
        username: String,
        display_name: String,
    },
    Reissue,
    AuditVerify,
    AuditCheckpoint {
        settle: Duration,
    },
}

fn parse(args: &[String]) -> Result<Command, String> {
    let (command, rest) = args.split_first().ok_or_else(|| USAGE.to_owned())?;
    let mut username: Option<String> = None;
    let mut display_name: Option<String> = None;
    let mut reissue: bool = false;
    let mut settle_seconds: u64 = 5;
    let mut iter = rest.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--username" => username = iter.next().cloned(),
            "--display-name" => display_name = iter.next().cloned(),
            "--reissue" => reissue = true,
            "--settle-seconds" => {
                settle_seconds = iter
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|v: &u64| *v <= 3600)
                    .ok_or("--settle-seconds expects 0-3600")?;
            }
            other => return Err(format!("unknown argument {other:?}\n{USAGE}")),
        }
    }
    match command.as_str() {
        "bootstrap-super-admin" if reissue => Ok(Command::Reissue),
        "bootstrap-super-admin" => match (username, display_name) {
            (Some(username), Some(display_name)) => Ok(Command::Bootstrap {
                username,
                display_name,
            }),
            _ => Err(format!(
                "--username and --display-name are required\n{USAGE}"
            )),
        },
        "audit-verify" => Ok(Command::AuditVerify),
        "audit-checkpoint" => Ok(Command::AuditCheckpoint {
            settle: Duration::from_secs(settle_seconds),
        }),
        _ => Err(USAGE.to_owned()),
    }
}

fn print_credential(credential: &BootstrapCredential) {
    let expires: String = credential
        .expires_at
        .format(&Rfc3339)
        .unwrap_or_else(|_| credential.expires_at.to_string());
    println!();
    println!("Super Admin username : {}", credential.username);
    println!(
        "Temporary password   : {}",
        credential.temporary_password.expose_secret()
    );
    println!("Expires at (UTC)     : {expires}");
    println!();
    println!("Shown once. Single use. Sign in at POST /api/v1/auth/login, then enroll TOTP");
    println!("and set a permanent password to activate the account.");
}

async fn run(command: Command, pool: &PgPool) -> Result<bool, String> {
    let clock = SystemClock;
    match command {
        Command::Bootstrap {
            username,
            display_name,
        } => {
            let hasher = PasswordHasher::new(1).map_err(|e| e.to_string())?;
            let credential = bootstrap::bootstrap_super_admin(
                pool,
                &hasher,
                &clock as &dyn Clock,
                &username,
                &display_name,
            )
            .await
            .map_err(|e| e.to_string())?;
            tracing::info!(user_id = %credential.user_id, "platform bootstrap completed; Super Admin pending activation");
            print_credential(&credential);
            Ok(true)
        }
        Command::Reissue => {
            let hasher = PasswordHasher::new(1).map_err(|e| e.to_string())?;
            let credential =
                bootstrap::reissue_super_admin_credential(pool, &hasher, &clock as &dyn Clock)
                    .await
                    .map_err(|e| e.to_string())?;
            tracing::info!(user_id = %credential.user_id, "Super Admin temporary password reissued");
            print_credential(&credential);
            Ok(true)
        }
        Command::AuditVerify => {
            let scope = PlatformAuditScope::local_operator();
            let mut intact: bool = true;
            let streams: Vec<Uuid> = chain::list_streams(pool, scope)
                .await
                .map_err(|e| e.to_string())?;
            for stream in &streams {
                let report = chain::verify_stream(pool, scope, *stream)
                    .await
                    .map_err(|e| e.to_string())?;
                match &report.failure {
                    None => {
                        tracing::info!(stream = %stream, events = report.events_verified, head_seq = report.head_seq, "security event chain intact")
                    }
                    Some(reason) => {
                        intact = false;
                        tracing::error!(stream = %stream, events = report.events_verified, reason = %reason, "security event chain BROKEN");
                    }
                }
                if *stream != stacknerve::audit::PLATFORM_STREAM {
                    let activity = activity::verify(pool, scope, *stream)
                        .await
                        .map_err(|e| e.to_string())?;
                    match &activity.failure {
                        None => {
                            tracing::info!(organization = %stream, checkpoints = activity.checkpoints_verified, events = activity.events_verified, "database activity checkpoints intact")
                        }
                        Some(reason) => {
                            intact = false;
                            tracing::error!(organization = %stream, reason = %reason, "database activity checkpoints BROKEN");
                        }
                    }
                }
            }
            tracing::info!(
                streams = streams.len(),
                intact,
                "audit verification finished"
            );
            Ok(intact)
        }
        Command::AuditCheckpoint { settle } => {
            let streams: Vec<Uuid> =
                chain::list_streams(pool, PlatformAuditScope::local_operator())
                    .await
                    .map_err(|e| e.to_string())?;
            for organization in streams
                .into_iter()
                .filter(|s| *s != stacknerve::audit::PLATFORM_STREAM)
            {
                match activity::checkpoint(pool, organization, settle, clock.now())
                    .await
                    .map_err(|e| e.to_string())?
                {
                    Some(summary) => {
                        tracing::info!(organization = %organization, checkpoint = summary.checkpoint_seq, events = summary.event_count, "activity checkpoint written")
                    }
                    None => {
                        tracing::info!(organization = %organization, "no new settled activity events")
                    }
                }
            }
            Ok(true)
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command: Command = match parse(&args) {
        Ok(command) => command,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    let config: Config = match app::bootstrap(ConfigProfile::Migrator) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let pool: PgPool = db::create_lazy_pool(&config.database, PoolPurpose::Migrations);
    let result = run(command, &pool).await;
    pool.close().await;
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(message) => {
            tracing::error!(error = %message, "command failed");
            ExitCode::FAILURE
        }
    }
}
