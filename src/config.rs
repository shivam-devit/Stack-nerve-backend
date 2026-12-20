//! Typed, validated process configuration.
//!
//! Configuration is read from process environment variables. In local development those
//! variables are populated from the single repository-root `.env` file by the binaries
//! (variables already present in the process environment take precedence).
//!
//! Each process only loads the database credentials it needs:
//! the API server loads the runtime role, the migration binary loads the migration role.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use ipnet::IpNet;
use secrecy::SecretString;
use tracing_subscriber::EnvFilter;

use crate::net::parse_network;
use crate::security::secret_box::SecretBox;

const DEFAULT_APP_HOST: &str = "127.0.0.1";
const DEFAULT_APP_PORT: u16 = 9999;
const DEFAULT_DATABASE_PORT: u16 = 5432;
const DEFAULT_POOL_MAX_CONNECTIONS: u32 = 10;
const DEFAULT_ACQUIRE_TIMEOUT_MS: u64 = 3_000;
const DEFAULT_STATEMENT_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_LOG_LEVEL: &str = "info";

const POOL_MAX_CONNECTIONS_RANGE: (u32, u32) = (1, 100);
const ACQUIRE_TIMEOUT_MS_RANGE: (u64, u64) = (100, 60_000);
const STATEMENT_TIMEOUT_MS_RANGE: (u64, u64) = (100, 300_000);
const MAX_IDENTIFIER_LEN: usize = 63;

// Customer database connectors (Phase 3).
const DEFAULT_CONNECTOR_GLOBAL_MAX: u32 = 32;
const DEFAULT_CONNECTOR_PER_CONNECTION_MAX: u32 = 4;
const DEFAULT_CONNECTOR_STATEMENT_TIMEOUT_MS: u64 = 15_000;
const DEFAULT_CONNECTOR_CONNECT_TIMEOUT_MS: u64 = 5_000;
const CONNECTOR_GLOBAL_MAX_RANGE: (u32, u32) = (1, 1_000);
const CONNECTOR_PER_CONNECTION_MAX_RANGE: (u32, u32) = (1, 32);
const CONNECTOR_STATEMENT_TIMEOUT_MS_RANGE: (u64, u64) = (500, 25_000);
const CONNECTOR_CONNECT_TIMEOUT_MS_RANGE: (u64, u64) = (500, 20_000);
const CONNECTOR_BULK_CONCURRENCY_RANGE: (u32, u32) = (1, 64);

/// Which process is loading configuration. Determines which database credentials are required.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigProfile {
    /// The HTTP API server. Uses the least-privileged runtime role.
    Api,
    /// The explicit migration command. Uses the migration (schema owner) role.
    Migrator,
}

/// Deployment environment of the running process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppEnvironment {
    Local,
    Development,
    Staging,
    Production,
}

impl AppEnvironment {
    /// Environments that must use verified TLS for database connections.
    pub fn requires_verified_tls(self) -> bool {
        matches!(self, Self::Staging | Self::Production)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Development => "development",
            Self::Staging => "staging",
            Self::Production => "production",
        }
    }
}

impl FromStr for AppEnvironment {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "local" => Ok(Self::Local),
            "development" => Ok(Self::Development),
            "staging" => Ok(Self::Staging),
            "production" => Ok(Self::Production),
            _ => Err(()),
        }
    }
}

impl fmt::Display for AppEnvironment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// PostgreSQL TLS mode, mirroring libpq `sslmode` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseSslMode {
    Disable,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

impl DatabaseSslMode {
    fn is_verified(self) -> bool {
        matches!(self, Self::VerifyCa | Self::VerifyFull)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disable => "disable",
            Self::Prefer => "prefer",
            Self::Require => "require",
            Self::VerifyCa => "verify-ca",
            Self::VerifyFull => "verify-full",
        }
    }
}

impl FromStr for DatabaseSslMode {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "disable" => Ok(Self::Disable),
            "prefer" => Ok(Self::Prefer),
            "require" => Ok(Self::Require),
            "verify-ca" => Ok(Self::VerifyCa),
            "verify-full" => Ok(Self::VerifyFull),
            _ => Err(()),
        }
    }
}

/// Complete validated configuration for one process.
#[derive(Debug)]
pub struct Config {
    pub environment: AppEnvironment,
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub log: LogConfig,
    /// Present for the API profile only.
    pub security: Option<SecurityConfig>,
}

/// Authentication and secret-handling settings (API profile).
#[derive(Debug)]
pub struct SecurityConfig {
    /// Base64 256-bit key encrypting TOTP secrets at rest (`SECRETS_ENCRYPTION_KEY`).
    pub encryption_key: SecretString,
    /// Proxies whose `X-Forwarded-For` is trusted (`TRUSTED_PROXIES`, comma-separated CIDRs).
    pub trusted_proxies: Vec<IpNet>,
    /// `Secure` cookies (and the `__Host-` prefix) everywhere except APP_ENV=local.
    pub cookie_secure: bool,
    /// Customer database connector limits and the credential encryption key.
    pub connectors: ConnectorConfig,
}

/// Customer database connectors: credential key and global resource limits.
#[derive(Debug)]
pub struct ConnectorConfig {
    /// Base64 256-bit key encrypting customer database credentials and data-operation
    /// specifications (`CONNECTOR_CREDENTIALS_KEY`); separate from the TOTP key.
    pub credentials_key: SecretString,
    /// Upper bound on customer database connections across all pools (`CONNECTOR_POOL_GLOBAL_MAX`).
    pub global_max_connections: u32,
    /// Upper bound per registered connection pool (`CONNECTOR_POOL_MAX_PER_CONNECTION`).
    pub per_connection_max: u32,
    /// Server-side statement timeout on customer sessions (`CONNECTOR_STATEMENT_TIMEOUT_MS`);
    /// kept below the 30 s request timeout so a query never outlives its request.
    pub statement_timeout: Duration,
    /// TCP connect and pool acquisition timeout (`CONNECTOR_CONNECT_TIMEOUT_MS`).
    pub connect_timeout: Duration,
    /// Targets executed concurrently by a multi-database operation (`CONNECTOR_BULK_CONCURRENCY`;
    /// default: available CPU cores, at most 8).
    pub bulk_concurrency: u32,
}

impl ConnectorConfig {
    /// Test-friendly limits with the given key.
    pub fn with_key(credentials_key: SecretString) -> Self {
        Self {
            credentials_key,
            global_max_connections: DEFAULT_CONNECTOR_GLOBAL_MAX,
            per_connection_max: DEFAULT_CONNECTOR_PER_CONNECTION_MAX,
            statement_timeout: Duration::from_millis(DEFAULT_CONNECTOR_STATEMENT_TIMEOUT_MS),
            connect_timeout: Duration::from_millis(DEFAULT_CONNECTOR_CONNECT_TIMEOUT_MS),
            bulk_concurrency: default_bulk_concurrency(),
        }
    }
}

fn default_bulk_concurrency() -> u32 {
    let cores: usize = std::thread::available_parallelism().map_or(2, |n| n.get());
    u32::try_from(cores.min(8)).unwrap_or(8)
}

#[derive(Debug, Clone, Copy)]
pub struct ServerConfig {
    pub host: IpAddr,
    pub port: u16,
}

impl ServerConfig {
    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.host, self.port)
    }
}

/// Database endpoint, credentials for the loading profile, and pool limits.
///
/// `Debug` is safe to log: the password is a [`SecretString`] whose `Debug` output is redacted.
#[derive(Debug)]
pub struct DatabaseConfig {
    pub host: String,
    pub port: u16,
    pub name: String,
    pub ssl_mode: DatabaseSslMode,
    pub ssl_root_cert: Option<PathBuf>,
    pub username: String,
    pub password: SecretString,
    pub pool_max_connections: u32,
    pub acquire_timeout: Duration,
    pub statement_timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct LogConfig {
    /// A `tracing_subscriber::EnvFilter` directive string, e.g. `info` or `info,sqlx=warn`.
    pub filter: String,
}

/// All configuration problems found during validation, reported together.
#[derive(Debug, thiserror::Error)]
#[error("invalid configuration:\n  - {}", .problems.join("\n  - "))]
pub struct ConfigError {
    pub problems: Vec<String>,
}

impl Config {
    /// Load configuration from the process environment.
    pub fn from_env(profile: ConfigProfile) -> Result<Self, ConfigError> {
        Self::from_lookup(profile, |key| std::env::var(key).ok())
    }

    /// Load configuration from an arbitrary key lookup. Used directly by tests.
    pub fn from_lookup<F>(profile: ConfigProfile, lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut reader: Reader<F> = Reader {
            lookup,
            problems: Vec::new(),
        };

        let environment: Option<AppEnvironment> =
            reader.required_parsed("APP_ENV", "one of: local, development, staging, production");
        let host: Option<IpAddr> = reader.parsed_or(
            "APP_HOST",
            DEFAULT_APP_HOST,
            "an IP address, e.g. 127.0.0.1",
        );
        let port: Option<u16> = reader.port("APP_PORT", DEFAULT_APP_PORT);

        let db_host: Option<String> = reader.required("DATABASE_HOST");
        let db_port: Option<u16> = reader.port("DATABASE_PORT", DEFAULT_DATABASE_PORT);
        let db_name: Option<String> = reader.identifier("DATABASE_NAME");
        let ssl_mode: Option<DatabaseSslMode> = reader.parsed_or(
            "DATABASE_SSL_MODE",
            "prefer",
            "one of: disable, prefer, require, verify-ca, verify-full",
        );
        let ssl_root_cert: Option<PathBuf> =
            reader.optional("DATABASE_SSL_ROOT_CERT").map(PathBuf::from);

        let (user_key, password_key): (&str, &str) = match profile {
            ConfigProfile::Api => ("DATABASE_APP_USER", "DATABASE_APP_PASSWORD"),
            ConfigProfile::Migrator => ("DATABASE_MIGRATOR_USER", "DATABASE_MIGRATOR_PASSWORD"),
        };
        let username: Option<String> = reader.identifier(user_key);
        let password: Option<SecretString> = reader.required(password_key).map(SecretString::from);

        let pool_max_connections: Option<u32> = reader.bounded(
            "DATABASE_POOL_MAX_CONNECTIONS",
            DEFAULT_POOL_MAX_CONNECTIONS,
            POOL_MAX_CONNECTIONS_RANGE,
        );
        let acquire_timeout_ms: Option<u64> = reader.bounded(
            "DATABASE_ACQUIRE_TIMEOUT_MS",
            DEFAULT_ACQUIRE_TIMEOUT_MS,
            ACQUIRE_TIMEOUT_MS_RANGE,
        );
        let statement_timeout_ms: Option<u64> = reader.bounded(
            "DATABASE_STATEMENT_TIMEOUT_MS",
            DEFAULT_STATEMENT_TIMEOUT_MS,
            STATEMENT_TIMEOUT_MS_RANGE,
        );
        let log_filter: Option<String> = reader.log_filter("LOG_LEVEL");
        let security: Option<(SecretString, Vec<IpNet>)> = match profile {
            ConfigProfile::Api => reader.security(),
            ConfigProfile::Migrator => None,
        };
        let connectors: Option<ConnectorConfig> = match profile {
            ConfigProfile::Api => reader.connectors(),
            ConfigProfile::Migrator => None,
        };

        // Cross-field rules.
        if let (Some(env), Some(mode)) = (environment, ssl_mode)
            && env.requires_verified_tls()
            && !mode.is_verified()
        {
            reader.problem(format!(
                "DATABASE_SSL_MODE must be verify-ca or verify-full when APP_ENV={env} (got {})",
                mode.as_str()
            ));
        }
        if let (Some(env), Some(addr)) = (environment, host)
            && env == AppEnvironment::Local
            && !addr.is_loopback()
        {
            reader.problem(format!(
                "APP_HOST must be a loopback address when APP_ENV=local (got {addr}); \
                 do not expose the local API on the network"
            ));
        }

        let Reader { problems, .. } = reader;
        match (
            environment,
            host,
            port,
            db_host,
            db_port,
            db_name,
            ssl_mode,
            username,
            password,
            pool_max_connections,
            acquire_timeout_ms,
            statement_timeout_ms,
            log_filter,
        ) {
            (
                Some(environment),
                Some(host),
                Some(port),
                Some(db_host),
                Some(db_port),
                Some(db_name),
                Some(ssl_mode),
                Some(username),
                Some(password),
                Some(pool_max_connections),
                Some(acquire_timeout_ms),
                Some(statement_timeout_ms),
                Some(filter),
            ) if problems.is_empty() => Ok(Self {
                environment,
                server: ServerConfig { host, port },
                database: DatabaseConfig {
                    host: db_host,
                    port: db_port,
                    name: db_name,
                    ssl_mode,
                    ssl_root_cert,
                    username,
                    password,
                    pool_max_connections,
                    acquire_timeout: Duration::from_millis(acquire_timeout_ms),
                    statement_timeout: Duration::from_millis(statement_timeout_ms),
                },
                log: LogConfig { filter },
                security: security.zip(connectors).map(
                    |((encryption_key, trusted_proxies), connectors)| SecurityConfig {
                        encryption_key,
                        trusted_proxies,
                        cookie_secure: environment != AppEnvironment::Local,
                        connectors,
                    },
                ),
            }),
            _ => Err(ConfigError { problems }),
        }
    }
}

/// Accumulates problems while reading variables, so every error is reported at once.
struct Reader<F> {
    lookup: F,
    problems: Vec<String>,
}

impl<F> Reader<F>
where
    F: Fn(&str) -> Option<String>,
{
    fn problem(&mut self, message: String) {
        self.problems.push(message);
    }

    /// A present, non-blank value (trimmed).
    fn optional(&self, key: &str) -> Option<String> {
        (self.lookup)(key)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    }

    fn required(&mut self, key: &str) -> Option<String> {
        let value: Option<String> = self.optional(key);
        if value.is_none() {
            self.problem(format!("{key} is required"));
        }
        value
    }

    fn required_parsed<T: FromStr>(&mut self, key: &str, expected: &str) -> Option<T> {
        let raw: String = self.required(key)?;
        self.parse(key, &raw, expected)
    }

    fn parsed_or<T: FromStr>(&mut self, key: &str, default: &str, expected: &str) -> Option<T> {
        let raw: String = self.optional(key).unwrap_or_else(|| default.to_owned());
        self.parse(key, &raw, expected)
    }

    fn parse<T: FromStr>(&mut self, key: &str, raw: &str, expected: &str) -> Option<T> {
        match raw.parse::<T>() {
            Ok(value) => Some(value),
            Err(_) => {
                self.problem(format!("{key} must be {expected} (got {raw:?})"));
                None
            }
        }
    }

    fn port(&mut self, key: &str, default: u16) -> Option<u16> {
        let port: u16 = self.parsed_or(key, &default.to_string(), "a TCP port number 1-65535")?;
        if port == 0 {
            self.problem(format!("{key} must be a TCP port number 1-65535 (got 0)"));
            return None;
        }
        Some(port)
    }

    fn bounded<T>(&mut self, key: &str, default: T, (min, max): (T, T)) -> Option<T>
    where
        T: FromStr + PartialOrd + fmt::Display + Copy,
    {
        let expected: String = format!("an integer between {min} and {max}");
        let value: T = self.parsed_or(key, &default.to_string(), &expected)?;
        if value < min || value > max {
            self.problem(format!("{key} must be {expected} (got {value})"));
            return None;
        }
        Some(value)
    }

    /// PostgreSQL role or database name: conservative unquoted-identifier rules.
    fn identifier(&mut self, key: &str) -> Option<String> {
        let value: String = self.required(key)?;
        let mut chars = value.chars();
        let valid_start: bool = chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_');
        let valid_rest: bool =
            chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if !valid_start || !valid_rest || value.len() > MAX_IDENTIFIER_LEN {
            self.problem(format!(
                "{key} must be a lowercase PostgreSQL identifier ([a-z_][a-z0-9_]*, max {MAX_IDENTIFIER_LEN} chars)"
            ));
            return None;
        }
        Some(value)
    }

    fn security(&mut self) -> Option<(SecretString, Vec<IpNet>)> {
        let key: SecretString = SecretString::from(self.required("SECRETS_ENCRYPTION_KEY")?);
        if SecretBox::from_base64(&key).is_err() {
            self.problem(
                "SECRETS_ENCRYPTION_KEY must be the base64 encoding of exactly 32 random bytes"
                    .to_owned(),
            );
            return None;
        }
        let mut proxies: Vec<IpNet> = Vec::new();
        if let Some(raw) = self.optional("TRUSTED_PROXIES") {
            for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
                match parse_network(entry) {
                    Some(net) => proxies.push(net),
                    None => {
                        self.problem(format!(
                            "TRUSTED_PROXIES entry {entry:?} is not an IP address or CIDR"
                        ));
                        return None;
                    }
                }
            }
        }
        Some((key, proxies))
    }

    fn connectors(&mut self) -> Option<ConnectorConfig> {
        let key: Option<SecretString> = self
            .required("CONNECTOR_CREDENTIALS_KEY")
            .map(SecretString::from);
        if let Some(key) = &key
            && SecretBox::from_base64(key).is_err()
        {
            self.problem(
                "CONNECTOR_CREDENTIALS_KEY must be the base64 encoding of exactly 32 random bytes"
                    .to_owned(),
            );
        }
        let global: Option<u32> = self.bounded(
            "CONNECTOR_POOL_GLOBAL_MAX",
            DEFAULT_CONNECTOR_GLOBAL_MAX,
            CONNECTOR_GLOBAL_MAX_RANGE,
        );
        let per: Option<u32> = self.bounded(
            "CONNECTOR_POOL_MAX_PER_CONNECTION",
            DEFAULT_CONNECTOR_PER_CONNECTION_MAX,
            CONNECTOR_PER_CONNECTION_MAX_RANGE,
        );
        let statement: Option<u64> = self.bounded(
            "CONNECTOR_STATEMENT_TIMEOUT_MS",
            DEFAULT_CONNECTOR_STATEMENT_TIMEOUT_MS,
            CONNECTOR_STATEMENT_TIMEOUT_MS_RANGE,
        );
        let connect: Option<u64> = self.bounded(
            "CONNECTOR_CONNECT_TIMEOUT_MS",
            DEFAULT_CONNECTOR_CONNECT_TIMEOUT_MS,
            CONNECTOR_CONNECT_TIMEOUT_MS_RANGE,
        );
        let bulk: Option<u32> = self.bounded(
            "CONNECTOR_BULK_CONCURRENCY",
            default_bulk_concurrency(),
            CONNECTOR_BULK_CONCURRENCY_RANGE,
        );
        if let (Some(global), Some(per)) = (global, per)
            && per > global
        {
            self.problem(format!(
                "CONNECTOR_POOL_MAX_PER_CONNECTION ({per}) must not exceed CONNECTOR_POOL_GLOBAL_MAX ({global})"
            ));
            return None;
        }
        let key: SecretString = key.filter(|k| SecretBox::from_base64(k).is_ok())?;
        Some(ConnectorConfig {
            credentials_key: key,
            global_max_connections: global?,
            per_connection_max: per?,
            statement_timeout: Duration::from_millis(statement?),
            connect_timeout: Duration::from_millis(connect?),
            bulk_concurrency: bulk?,
        })
    }

    fn log_filter(&mut self, key: &str) -> Option<String> {
        let filter: String = self
            .optional(key)
            .unwrap_or_else(|| DEFAULT_LOG_LEVEL.to_owned());
        match EnvFilter::try_new(&filter) {
            Ok(_) => Some(filter),
            Err(error) => {
                self.problem(format!("{key} is not a valid log filter ({error})"));
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;
    use std::collections::HashMap;

    fn base() -> HashMap<&'static str, &'static str> {
        HashMap::from([
            ("APP_ENV", "local"),
            ("DATABASE_HOST", "localhost"),
            ("DATABASE_NAME", "stacknerve_dev"),
            ("DATABASE_APP_USER", "sn_app"),
            ("DATABASE_APP_PASSWORD", "app-secret"),
            ("DATABASE_MIGRATOR_USER", "sn_migrator"),
            ("DATABASE_MIGRATOR_PASSWORD", "migrator-secret"),
            (
                "SECRETS_ENCRYPTION_KEY",
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            ),
            (
                "CONNECTOR_CREDENTIALS_KEY",
                "HyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4=",
            ),
        ])
    }

    fn load(
        profile: ConfigProfile,
        vars: &HashMap<&'static str, &'static str>,
    ) -> Result<Config, ConfigError> {
        Config::from_lookup(profile, |key| vars.get(key).map(|v| (*v).to_owned()))
    }

    #[test]
    fn minimal_valid_configuration_uses_safe_defaults() {
        let config = load(ConfigProfile::Api, &base()).unwrap();
        assert_eq!(config.environment, AppEnvironment::Local);
        assert_eq!(config.server.socket_addr().to_string(), "127.0.0.1:9999");
        assert_eq!(config.database.port, 5432);
        assert_eq!(config.database.ssl_mode, DatabaseSslMode::Prefer);
        assert_eq!(config.database.pool_max_connections, 10);
        assert_eq!(config.database.acquire_timeout, Duration::from_secs(3));
        assert_eq!(config.database.statement_timeout, Duration::from_secs(5));
        assert_eq!(config.log.filter, "info");
    }

    #[test]
    fn profile_selects_only_its_own_credentials() {
        let api = load(ConfigProfile::Api, &base()).unwrap();
        assert_eq!(api.database.username, "sn_app");
        assert_eq!(api.database.password.expose_secret(), "app-secret");

        let migrator = load(ConfigProfile::Migrator, &base()).unwrap();
        assert_eq!(migrator.database.username, "sn_migrator");
        assert_eq!(
            migrator.database.password.expose_secret(),
            "migrator-secret"
        );
    }

    #[test]
    fn api_profile_does_not_require_migrator_secret() {
        let mut vars = base();
        vars.remove("DATABASE_MIGRATOR_USER");
        vars.remove("DATABASE_MIGRATOR_PASSWORD");
        assert!(load(ConfigProfile::Api, &vars).is_ok());
        assert!(load(ConfigProfile::Migrator, &vars).is_err());
    }

    #[test]
    fn reports_all_missing_required_values_together() {
        let error = load(ConfigProfile::Api, &HashMap::new()).unwrap_err();
        for key in [
            "APP_ENV",
            "DATABASE_HOST",
            "DATABASE_NAME",
            "DATABASE_APP_USER",
            "DATABASE_APP_PASSWORD",
        ] {
            assert!(
                error.problems.iter().any(|p| p.contains(key)),
                "missing problem for {key}: {error}"
            );
        }
    }

    #[test]
    fn rejects_out_of_range_and_malformed_values() {
        let mut vars = base();
        vars.insert("APP_PORT", "0");
        vars.insert("DATABASE_POOL_MAX_CONNECTIONS", "1000");
        vars.insert("DATABASE_ACQUIRE_TIMEOUT_MS", "abc");
        vars.insert("DATABASE_SSL_MODE", "sometimes");
        vars.insert("APP_ENV", "prod");
        vars.insert("LOG_LEVEL", "info,[[[");
        let error = load(ConfigProfile::Api, &vars).unwrap_err();
        assert_eq!(error.problems.len(), 6, "{error}");
    }

    #[test]
    fn rejects_unsafe_identifiers() {
        let mut vars = base();
        vars.insert("DATABASE_APP_USER", "sn_app; DROP ROLE x");
        vars.insert("DATABASE_NAME", "StackNerve");
        let error = load(ConfigProfile::Api, &vars).unwrap_err();
        assert_eq!(error.problems.len(), 2, "{error}");
    }

    #[test]
    fn production_requires_verified_database_tls() {
        let mut vars = base();
        vars.insert("APP_ENV", "production");
        vars.insert("APP_HOST", "0.0.0.0");
        vars.insert("DATABASE_SSL_MODE", "require");
        assert!(load(ConfigProfile::Api, &vars).is_err());

        vars.insert("DATABASE_SSL_MODE", "verify-full");
        assert!(load(ConfigProfile::Api, &vars).is_ok());
    }

    #[test]
    fn local_environment_must_bind_loopback() {
        let mut vars = base();
        vars.insert("APP_HOST", "0.0.0.0");
        assert!(load(ConfigProfile::Api, &vars).is_err());
    }

    #[test]
    fn debug_output_never_contains_secrets() {
        let config = load(ConfigProfile::Api, &base()).unwrap();
        let debug: String = format!("{config:?}");
        assert!(!debug.contains("app-secret"));
        assert!(!debug.contains("migrator-secret"));
    }

    #[test]
    fn api_requires_valid_encryption_key_and_parses_trusted_proxies() {
        let config = load(ConfigProfile::Api, &base()).unwrap();
        let security = config.security.unwrap();
        assert!(!security.cookie_secure, "local uses non-Secure cookies");
        assert!(security.trusted_proxies.is_empty());

        let mut vars = base();
        vars.insert("TRUSTED_PROXIES", "10.0.0.0/8, 127.0.0.1");
        let security = load(ConfigProfile::Api, &vars).unwrap().security.unwrap();
        assert_eq!(security.trusted_proxies.len(), 2);

        vars.insert("TRUSTED_PROXIES", "10.0.0.0/8,nope");
        assert!(load(ConfigProfile::Api, &vars).is_err());

        let mut vars = base();
        vars.insert("SECRETS_ENCRYPTION_KEY", "c2hvcnQ=");
        let error = load(ConfigProfile::Api, &vars).unwrap_err();
        assert!(!error.to_string().contains("c2hvcnQ="));
        vars.remove("SECRETS_ENCRYPTION_KEY");
        assert!(load(ConfigProfile::Api, &vars).is_err());
        let migrator = load(ConfigProfile::Migrator, &vars).unwrap();
        assert!(migrator.security.is_none());
    }

    #[test]
    fn errors_never_contain_secrets() {
        let mut vars = base();
        vars.insert("APP_PORT", "not-a-port");
        let error = load(ConfigProfile::Api, &vars).unwrap_err();
        assert!(!error.to_string().contains("app-secret"));
    }
}
