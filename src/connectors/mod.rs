//! Customer database connectors.
//!
//! A connector exposes only the capabilities its engine genuinely supports. Capabilities are
//! expressed twice: as a bitset ([`CapabilitySet`]) that the API reports and use cases check
//! before doing anything, and as narrow traits ([`SchemaDiscovery`], [`RecordBrowser`],
//! [`DataMutator`]) that an adapter implements. A future document-database adapter implements
//! `Connector` and the traits that fit it, with its own schema model; it is never forced into
//! relational primary-key / foreign-key abstractions.
//!
//! Connections to customer databases are pooled per (registered connection, credential version,
//! endpoint settings) by [`pools::PoolRegistry`], under a global connection budget.

pub mod pools;
pub mod postgres;

use std::fmt;
use std::future::Future;
use std::str::FromStr;

use secrecy::SecretString;
use serde::Serialize;

use crate::schema::model::{RelationalSchema, TableRef};

macro_rules! text_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name { $($variant),+ }
        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];
            pub fn as_str(self) -> &'static str { match self { $($name::$variant => $text),+ } }
        }
        impl FromStr for $name {
            type Err = ();
            fn from_str(value: &str) -> Result<Self, ()> {
                match value { $($text => Ok($name::$variant),)+ _ => Err(()) }
            }
        }
        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let raw: std::borrow::Cow<'de, str> = serde::Deserialize::deserialize(d)?;
                raw.parse().map_err(|_| serde::de::Error::custom(concat!("invalid ", stringify!($name))))
            }
        }
    };
}

text_enum!(
    /// Database engines with an implemented connector.
    Engine { PostgreSql => "postgresql" }
);

text_enum!(
    /// TLS policy towards a customer database endpoint (libpq `sslmode` semantics).
    TlsMode {
        Disable => "disable",
        Prefer => "prefer",
        Require => "require",
        VerifyCa => "verify-ca",
        VerifyFull => "verify-full",
    }
);

text_enum!(
    /// Connector capabilities. An engine advertises only what its adapter implements.
    Capability {
        ConnectionTest => "connection_test",
        DatabaseDiscovery => "database_discovery",
        SchemaDiscovery => "schema_discovery",
        RelationshipDiscovery => "relationship_discovery",
        RecordBrowse => "record_browse",
        QueryExecution => "query_execution",
        DataModification => "data_modification",
        Transactions => "transactions",
        Cancellation => "cancellation",
        Monitoring => "monitoring",
    }
);

/// Bitset of capabilities.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CapabilitySet(u16);

impl CapabilitySet {
    pub const fn of(capabilities: &[Capability]) -> Self {
        let mut bits: u16 = 0;
        let mut i: usize = 0;
        while i < capabilities.len() {
            bits |= 1 << (capabilities[i] as u16);
            i += 1;
        }
        Self(bits)
    }

    pub fn contains(self, capability: Capability) -> bool {
        self.0 & (1 << (capability as u16)) != 0
    }

    pub fn iter(self) -> impl Iterator<Item = Capability> {
        Capability::ALL
            .iter()
            .copied()
            .filter(move |c| self.contains(*c))
    }
}

impl Serialize for CapabilitySet {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

impl Engine {
    /// Capabilities implemented in this release. PostgreSQL: arbitrary query execution
    /// (SQL workbench) and monitoring belong to later phases and are not advertised.
    pub fn capabilities(self) -> CapabilitySet {
        match self {
            Self::PostgreSql => postgres::CAPABILITIES,
        }
    }
}

/// Where and as whom to connect. The password never appears in `Debug` output.
#[derive(Clone)]
pub struct ConnectTarget {
    pub host: String,
    pub port: u16,
    pub database: String,
    pub username: String,
    pub password: SecretString,
    pub tls: TlsMode,
}

impl fmt::Debug for ConnectTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectTarget")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("tls", &self.tls)
            .finish()
    }
}

/// Failure talking to a customer database. Carries a classification only: never SQL text,
/// parameter values or server messages (which can echo values).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConnectorError {
    #[error("database unreachable")]
    Unreachable,
    #[error("TLS negotiation failed")]
    Tls,
    #[error("authentication failed")]
    Authentication,
    #[error("database does not exist")]
    DatabaseMissing,
    #[error("permission denied by the database")]
    PermissionDenied,
    #[error("timed out")]
    Timeout,
    #[error("connector capacity exhausted")]
    CapacityExhausted,
    #[error("value rejected by the database")]
    InvalidValue,
    #[error("constraint violation")]
    ConstraintViolation,
    #[error("database error (SQLSTATE {0})")]
    Database(String),
    #[error("connector internal error: {0}")]
    Internal(String),
}

impl ConnectorError {
    /// Stable machine-readable code for API responses and target results.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unreachable => "database_unreachable",
            Self::Tls => "database_tls_failed",
            Self::Authentication => "database_authentication_failed",
            Self::DatabaseMissing => "database_missing",
            Self::PermissionDenied => "database_permission_denied",
            Self::Timeout => "database_timeout",
            Self::CapacityExhausted => "connector_capacity_exhausted",
            Self::InvalidValue => "database_invalid_value",
            Self::ConstraintViolation => "database_constraint_violation",
            Self::Database(_) => "database_error",
            Self::Internal(_) => "connector_error",
        }
    }
}

/// What part of a database to discover.
#[derive(Debug, Clone, Copy)]
pub enum DiscoveryScope<'a> {
    /// Every user schema, bounded by `max_tables`.
    Database { max_tables: u32 },
    /// One table, plus the foreign keys of other tables that reference it.
    Table(&'a TableRef),
}

/// A database visible on an endpoint (database discovery).
#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredDatabase {
    pub name: String,
    pub can_connect: bool,
}

/// Server identity returned by a connection test.
#[derive(Debug, Clone, Serialize)]
pub struct ServerInfo {
    pub engine: Engine,
    pub engine_version: String,
    pub database: String,
    pub current_user: String,
    pub read_only_session: bool,
    pub tls: bool,
}

/// Engine adapter identity: the handle type its operations run on.
pub trait Connector {
    type Handle: Clone + Send + Sync;
    const ENGINE: Engine;
}

pub trait ConnectionTester: Connector {
    fn test(
        &self,
        target: &ConnectTarget,
    ) -> impl Future<Output = Result<ServerInfo, ConnectorError>> + Send;
}

pub trait DatabaseDiscovery: Connector {
    fn list_databases(
        &self,
        target: &ConnectTarget,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<DiscoveredDatabase>, ConnectorError>> + Send;
}

pub trait SchemaDiscovery: Connector {
    fn discover(
        &self,
        handle: &Self::Handle,
        scope: DiscoveryScope<'_>,
    ) -> impl Future<Output = Result<RelationalSchema, ConnectorError>> + Send;
}
