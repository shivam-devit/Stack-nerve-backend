//! Audit: security/administration events (hash-chained per organization stream) and the
//! database-activity event contract (per-event digest + chained checkpoints).
//!
//! Audit records are metadata only. Event types are closed enums and details are a bounded
//! map of short scalar values, so credentials, tokens, TOTP secrets, recovery codes, SQL text,
//! parameters, results and record values cannot be represented.

pub mod activity;
pub mod chain;
pub mod query;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::str::FromStr;

use serde::Serialize;
use uuid::Uuid;

use crate::authorization::{Permission, Principal, ResourcePath};
use crate::db::DbScope;

/// Stream id used for events that belong to no organization (platform events).
pub const PLATFORM_STREAM: Uuid = Uuid::nil();
const MAX_DETAIL_ENTRIES: usize = 12;
const MAX_DETAIL_STRING_CHARS: usize = 128;

macro_rules! string_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name { $($variant),+ }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];
            pub fn as_str(self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }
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
    };
}

string_enum!(
    /// Security and administration audit actions.
    SecurityAction {
        BootstrapCompleted => "platform.bootstrap.completed",
        BootstrapCredentialReissued => "platform.bootstrap.credential_reissued",
        LoginPasswordVerified => "auth.login.password_verified",
        LoginFailed => "auth.login.failed",
        LoginThrottled => "auth.login.throttled",
        LoginSucceeded => "auth.login.succeeded",
        TotpVerificationFailed => "auth.totp.verification_failed",
        TotpReplayRejected => "auth.totp.replay_rejected",
        RecoveryCodeUsed => "auth.recovery_code.used",
        TotpEnrollmentStarted => "auth.totp.enrollment_started",
        TotpEnrolled => "auth.totp.enrolled",
        IpDenied => "auth.ip.denied",
        SessionCreated => "session.created",
        SessionExpired => "session.expired",
        SessionRevoked => "session.revoked",
        UserCreated => "user.created",
        UserActivated => "user.activated",
        UserSuspended => "user.suspended",
        UserReinstated => "user.reinstated",
        UserRevoked => "user.revoked",
        UserTemporaryPasswordReissued => "user.temporary_password_reissued",
        UserTotpReset => "user.totp_reset",
        OrganizationCreated => "organization.created",
        OrganizationAdminPromoted => "organization.admin.promoted",
        PermissionGranted => "permission.granted",
        PermissionRevoked => "permission.revoked",
        IpAllowlistChanged => "ip_allowlist.changed",
        ProjectCreated => "project.created",
        EnvironmentCreated => "environment.created",
        EndpointRegistered => "database.endpoint.registered",
        CredentialProfileCreated => "database.credential_profile.created",
        CredentialRotated => "database.credential.rotated",
        LogicalDatabaseRegistered => "database.logical_database.registered",
        ConnectionRegistered => "database.connection.registered",
        ConnectionUpdated => "database.connection.updated",
        RelationshipConfigured => "schema.relationship.configured",
        DriftAccepted => "schema.drift.accepted",
        OperationPreviewed => "data.operation.previewed",
        OperationApproved => "data.operation.approved",
    }
);

string_enum!(Outcome {
    Success => "success",
    Failure => "failure",
    Denied => "denied",
});

string_enum!(TargetType {
    User => "user",
    Organization => "organization",
    Session => "session",
    Grant => "grant",
    Project => "project",
    Environment => "environment",
    Endpoint => "database_endpoint",
    CredentialProfile => "credential_profile",
    LogicalDatabase => "logical_database",
    Connection => "database_connection",
    Operation => "data_operation",
});

/// Bounded, scalar-only event details.
#[derive(Debug, Clone, Default)]
pub struct Details(BTreeMap<&'static str, DetailValue>);

#[derive(Debug, Clone, PartialEq)]
pub enum DetailValue {
    Text(String),
    Int(i64),
    Bool(bool),
}

impl Details {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn text(mut self, key: &'static str, value: &str) -> Self {
        if self.0.len() < MAX_DETAIL_ENTRIES {
            let bounded: String = value.chars().take(MAX_DETAIL_STRING_CHARS).collect();
            self.0.insert(key, DetailValue::Text(bounded));
        }
        self
    }

    pub fn int(mut self, key: &'static str, value: i64) -> Self {
        if self.0.len() < MAX_DETAIL_ENTRIES {
            self.0.insert(key, DetailValue::Int(value));
        }
        self
    }

    pub fn flag(mut self, key: &'static str, value: bool) -> Self {
        if self.0.len() < MAX_DETAIL_ENTRIES {
            self.0.insert(key, DetailValue::Bool(value));
        }
        self
    }

    pub fn to_json(&self) -> serde_json::Value {
        let map: serde_json::Map<String, serde_json::Value> = self
            .0
            .iter()
            .map(|(k, v)| {
                let value: serde_json::Value = match v {
                    DetailValue::Text(s) => serde_json::Value::from(s.as_str()),
                    DetailValue::Int(i) => serde_json::Value::from(*i),
                    DetailValue::Bool(b) => serde_json::Value::from(*b),
                };
                ((*k).to_owned(), value)
            })
            .collect();
        serde_json::Value::Object(map)
    }
}

/// A security event to append. Organization `None` = platform stream.
#[derive(Debug, Clone)]
pub struct NewSecurityEvent {
    pub organization_id: Option<Uuid>,
    pub action: SecurityAction,
    pub outcome: Outcome,
    pub actor_user_id: Option<Uuid>,
    pub target: Option<(TargetType, Uuid)>,
    pub source_ip: Option<IpAddr>,
    pub request_id: Option<Uuid>,
    pub details: Details,
}

impl NewSecurityEvent {
    pub fn new(action: SecurityAction, outcome: Outcome, organization_id: Option<Uuid>) -> Self {
        Self {
            organization_id,
            action,
            outcome,
            actor_user_id: None,
            target: None,
            source_ip: None,
            request_id: None,
            details: Details::new(),
        }
    }

    pub fn actor(mut self, actor: Uuid) -> Self {
        self.actor_user_id = Some(actor);
        self
    }

    pub fn target(mut self, kind: TargetType, id: Uuid) -> Self {
        self.target = Some((kind, id));
        self
    }

    pub fn context(mut self, ctx: &RequestContext) -> Self {
        self.source_ip = Some(ctx.source_ip);
        self.request_id = Some(ctx.request_id);
        self
    }

    pub fn details(mut self, details: Details) -> Self {
        self.details = details;
        self
    }
}

/// Per-request metadata recorded with audit events.
#[derive(Debug, Clone, Copy)]
pub struct RequestContext {
    pub source_ip: IpAddr,
    pub request_id: Uuid,
}

#[derive(Debug, thiserror::Error)]
#[error("not permitted to read audit events")]
pub struct AuditForbidden;

/// Read-only, metadata-only access to every organization's audit events.
/// Constructible only from a principal holding `platform.audit.read_all` (or by the local
/// operator CLI). It grants nothing outside the audit tables.
#[derive(Debug, Clone, Copy)]
pub struct PlatformAuditScope {
    actor: Option<Uuid>,
}

impl PlatformAuditScope {
    pub fn authorize(principal: &Principal) -> Result<Self, AuditForbidden> {
        if principal.has_platform_permission(Permission::PlatformAuditReadAll) {
            Ok(Self {
                actor: Some(principal.user_id),
            })
        } else {
            Err(AuditForbidden)
        }
    }

    /// For the local `stacknerve-admin audit-verify` command run by the operator.
    pub fn local_operator() -> Self {
        Self { actor: None }
    }

    pub(crate) fn db_scope(self) -> DbScope {
        DbScope::platform_audit(self.actor)
    }
}

/// Audit read access: either one organization (requires `audit.read` there) or the platform.
#[derive(Debug, Clone, Copy)]
pub enum AuditReadScope {
    Organization { actor: Uuid, organization: Uuid },
    Platform(PlatformAuditScope),
}

impl AuditReadScope {
    pub fn own_organization(principal: &Principal) -> Result<Self, AuditForbidden> {
        let organization: Uuid = principal.organization_id.ok_or(AuditForbidden)?;
        if principal.allows(
            Permission::AuditRead,
            &ResourcePath::organization(organization),
        ) {
            Ok(Self::Organization {
                actor: principal.user_id,
                organization,
            })
        } else {
            Err(AuditForbidden)
        }
    }

    pub(crate) fn db_scope(self) -> DbScope {
        match self {
            Self::Organization {
                actor,
                organization,
            } => DbScope::tenant_read_only(actor, organization),
            Self::Platform(scope) => scope.db_scope(),
        }
    }

    /// Organization filter forced by the scope (organization scope cannot be widened).
    pub(crate) fn forced_organization(self) -> Option<Uuid> {
        match self {
            Self::Organization { organization, .. } => Some(organization),
            Self::Platform(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn details_are_bounded_and_sorted() {
        let mut details = Details::new().text("z", &"x".repeat(500)).int("a", 5);
        for i in 0..20 {
            details = details.flag(
                [
                    "k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7", "k8", "k9", "k10", "k11",
                    "k12", "k13", "k14", "k15", "k16", "k17", "k18", "k19",
                ][i],
                true,
            );
        }
        let json = details.to_json();
        let map = json.as_object().unwrap();
        assert_eq!(map.len(), MAX_DETAIL_ENTRIES);
        assert_eq!(
            map["z"].as_str().unwrap().chars().count(),
            MAX_DETAIL_STRING_CHARS
        );
    }

    #[test]
    fn action_names_round_trip() {
        for action in SecurityAction::ALL {
            assert_eq!(action.as_str().parse::<SecurityAction>(), Ok(*action));
            assert!(action.as_str().len() <= 64);
        }
    }
}
