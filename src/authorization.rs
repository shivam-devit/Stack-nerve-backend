//! Fixed roles, permissions and permission bundles, and in-memory permission evaluation.
//!
//! There is no custom role or permission builder. Roles carry fixed permissions; developers
//! receive capabilities through predefined bundles granted at a scope. A request's grants are
//! loaded once (single query) and evaluated here without further database calls.

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use serde::Serialize;
use uuid::Uuid;

/// Upper bound on grants per user (bounded memory per request).
pub const MAX_GRANTS_PER_USER: usize = 100;

macro_rules! permissions {
    ($($variant:ident = $bit:literal => $name:literal),+ $(,)?) => {
        /// Fixed permission catalogue.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[repr(u8)]
        pub enum Permission { $($variant = $bit),+ }

        impl Permission {
            pub const ALL: &'static [Permission] = &[$(Permission::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self { $(Permission::$variant => $name),+ }
            }
        }

        impl FromStr for Permission {
            type Err = ();
            fn from_str(value: &str) -> Result<Self, ()> {
                match value { $($name => Ok(Permission::$variant),)+ _ => Err(()) }
            }
        }
    };
}

permissions! {
    OrganizationUsersRead = 0 => "organization.users.read",
    OrganizationUsersManage = 1 => "organization.users.manage",
    OrganizationAdminPromote = 2 => "organization.admin.promote",
    OrganizationPermissionsManage = 3 => "organization.permissions.manage",
    ConnectionRead = 4 => "connection.read",
    ConnectionManage = 5 => "connection.manage",
    SchemaRead = 6 => "schema.read",
    QueryExecuteRead = 7 => "query.execute.read",
    QueryExecuteWrite = 8 => "query.execute.write",
    DataUpdate = 9 => "data.update",
    DataBulkUpdate = 10 => "data.bulk_update",
    ProductionWrite = 11 => "production.write",
    AuditRead = 12 => "audit.read",
    PlatformOrganizationCreate = 13 => "platform.organization.create",
    PlatformOrganizationRead = 14 => "platform.organization.read",
    PlatformAuditReadAll = 15 => "platform.audit.read_all",
}

impl Serialize for Permission {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bitset of permissions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PermissionSet(u32);

impl PermissionSet {
    pub const EMPTY: PermissionSet = PermissionSet(0);

    pub const fn of(permissions: &[Permission]) -> Self {
        let mut bits: u32 = 0;
        let mut i: usize = 0;
        while i < permissions.len() {
            bits |= 1 << (permissions[i] as u8);
            i += 1;
        }
        PermissionSet(bits)
    }

    pub fn contains(self, permission: Permission) -> bool {
        self.0 & (1 << (permission as u8)) != 0
    }

    pub fn union(self, other: PermissionSet) -> PermissionSet {
        PermissionSet(self.0 | other.0)
    }

    pub fn iter(self) -> impl Iterator<Item = Permission> {
        Permission::ALL
            .iter()
            .copied()
            .filter(move |p| self.contains(*p))
    }
}

/// Write permissions that additionally require `production.write` in production environments.
const WRITE_PERMISSIONS: PermissionSet = PermissionSet::of(&[
    Permission::QueryExecuteWrite,
    Permission::DataUpdate,
    Permission::DataBulkUpdate,
]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum Role {
    #[serde(rename = "PLATFORM_SUPER_ADMIN")]
    PlatformSuperAdmin,
    #[serde(rename = "ORGANIZATION_ADMIN")]
    OrganizationAdmin,
    #[serde(rename = "DEVELOPER")]
    Developer,
}

impl Role {
    pub const ALL: &'static [Role] = &[
        Role::PlatformSuperAdmin,
        Role::OrganizationAdmin,
        Role::Developer,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::PlatformSuperAdmin => "PLATFORM_SUPER_ADMIN",
            Self::OrganizationAdmin => "ORGANIZATION_ADMIN",
            Self::Developer => "DEVELOPER",
        }
    }

    /// Permissions implied by the role itself.
    /// Super Admin permissions are platform-level and never apply to an organization's data.
    pub fn permissions(self) -> PermissionSet {
        match self {
            Self::PlatformSuperAdmin => PermissionSet::of(&[
                Permission::PlatformOrganizationCreate,
                Permission::PlatformOrganizationRead,
                Permission::PlatformAuditReadAll,
            ]),
            Self::OrganizationAdmin => PermissionSet::of(&[
                Permission::OrganizationUsersRead,
                Permission::OrganizationUsersManage,
                Permission::OrganizationAdminPromote,
                Permission::OrganizationPermissionsManage,
                Permission::ConnectionRead,
                Permission::ConnectionManage,
                Permission::AuditRead,
            ]),
            Self::Developer => PermissionSet::EMPTY,
        }
    }
}

impl FromStr for Role {
    type Err = ();
    fn from_str(value: &str) -> Result<Self, ()> {
        match value {
            "PLATFORM_SUPER_ADMIN" => Ok(Self::PlatformSuperAdmin),
            "ORGANIZATION_ADMIN" => Ok(Self::OrganizationAdmin),
            "DEVELOPER" => Ok(Self::Developer),
            _ => Err(()),
        }
    }
}

/// Predefined permission bundles assignable to organization members.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum Bundle {
    #[serde(rename = "DATABASE_READ")]
    DatabaseRead,
    #[serde(rename = "DATABASE_WRITE")]
    DatabaseWrite,
    #[serde(rename = "BULK_UPDATE")]
    BulkUpdate,
    #[serde(rename = "PRODUCTION_WRITE")]
    ProductionWrite,
}

impl Bundle {
    pub const ALL: &'static [Bundle] = &[
        Bundle::DatabaseRead,
        Bundle::DatabaseWrite,
        Bundle::BulkUpdate,
        Bundle::ProductionWrite,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::DatabaseRead => "DATABASE_READ",
            Self::DatabaseWrite => "DATABASE_WRITE",
            Self::BulkUpdate => "BULK_UPDATE",
            Self::ProductionWrite => "PRODUCTION_WRITE",
        }
    }

    pub fn permissions(self) -> PermissionSet {
        match self {
            Self::DatabaseRead => PermissionSet::of(&[
                Permission::ConnectionRead,
                Permission::SchemaRead,
                Permission::QueryExecuteRead,
            ]),
            Self::DatabaseWrite => PermissionSet::of(&[
                Permission::ConnectionRead,
                Permission::SchemaRead,
                Permission::QueryExecuteRead,
                Permission::QueryExecuteWrite,
                Permission::DataUpdate,
            ]),
            Self::BulkUpdate => PermissionSet::of(&[Permission::DataBulkUpdate]),
            Self::ProductionWrite => PermissionSet::of(&[Permission::ProductionWrite]),
        }
    }
}

impl FromStr for Bundle {
    type Err = ();
    fn from_str(value: &str) -> Result<Self, ()> {
        match value {
            "DATABASE_READ" => Ok(Self::DatabaseRead),
            "DATABASE_WRITE" => Ok(Self::DatabaseWrite),
            "BULK_UPDATE" => Ok(Self::BulkUpdate),
            "PRODUCTION_WRITE" => Ok(Self::ProductionWrite),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ScopeType {
    Organization,
    Project,
    Environment,
    Connection,
}

impl ScopeType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Organization => "organization",
            Self::Project => "project",
            Self::Environment => "environment",
            Self::Connection => "connection",
        }
    }
}

impl FromStr for ScopeType {
    type Err = ();
    fn from_str(value: &str) -> Result<Self, ()> {
        match value {
            "organization" => Ok(Self::Organization),
            "project" => Ok(Self::Project),
            "environment" => Ok(Self::Environment),
            "connection" => Ok(Self::Connection),
            _ => Err(()),
        }
    }
}

/// A concrete scope: type plus id. Ids are UUIDs, so a grant on one project can never match
/// a sibling project, environment or connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Scope {
    pub kind: ScopeType,
    pub id: Uuid,
}

/// Location of a resource in the hierarchy, resolved from authoritative server-side data
/// (never from client input). Permissions granted at any ancestor apply.
#[derive(Debug, Clone, Copy)]
pub struct ResourcePath {
    pub organization: Uuid,
    pub project: Option<Uuid>,
    pub environment: Option<Uuid>,
    pub connection: Option<Uuid>,
    pub production: bool,
}

impl ResourcePath {
    pub fn organization(organization: Uuid) -> Self {
        Self {
            organization,
            project: None,
            environment: None,
            connection: None,
            production: false,
        }
    }
}

/// Grants of one user, indexed by scope (bitset per scope).
#[derive(Debug, Clone, Default)]
pub struct Grants {
    by_scope: HashMap<Scope, PermissionSet>,
}

impl Grants {
    pub fn from_rows<I>(rows: I) -> Self
    where
        I: IntoIterator<Item = (Bundle, Scope)>,
    {
        let mut by_scope: HashMap<Scope, PermissionSet> = HashMap::new();
        for (bundle, scope) in rows.into_iter().take(MAX_GRANTS_PER_USER) {
            let entry: &mut PermissionSet = by_scope.entry(scope).or_default();
            *entry = entry.union(bundle.permissions());
        }
        Self { by_scope }
    }

    fn at(&self, kind: ScopeType, id: Option<Uuid>) -> PermissionSet {
        id.and_then(|id| self.by_scope.get(&Scope { kind, id }).copied())
            .unwrap_or_default()
    }
}

/// The authenticated actor of a request.
#[derive(Debug, Clone)]
pub struct Principal {
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub organization_id: Option<Uuid>,
    pub role: Role,
    pub username: String,
    pub display_name: String,
    pub grants: Grants,
}

impl Principal {
    /// Platform-level permissions (Super Admin only; never organization data access).
    pub fn platform_permissions(&self) -> PermissionSet {
        match self.role {
            Role::PlatformSuperAdmin => self.role.permissions(),
            _ => PermissionSet::EMPTY,
        }
    }

    pub fn has_platform_permission(&self, permission: Permission) -> bool {
        self.platform_permissions().contains(permission)
    }

    /// Effective permissions at `path`. Empty for any organization other than the principal's
    /// own (cross-organization access is impossible by construction).
    pub fn permissions_at(&self, path: &ResourcePath) -> PermissionSet {
        if self.organization_id != Some(path.organization) {
            return PermissionSet::EMPTY;
        }
        let role: PermissionSet = match self.role {
            Role::PlatformSuperAdmin => PermissionSet::EMPTY,
            other => other.permissions(),
        };
        role.union(
            self.grants
                .at(ScopeType::Organization, Some(path.organization)),
        )
        .union(self.grants.at(ScopeType::Project, path.project))
        .union(self.grants.at(ScopeType::Environment, path.environment))
        .union(self.grants.at(ScopeType::Connection, path.connection))
    }

    pub fn allows(&self, permission: Permission, path: &ResourcePath) -> bool {
        let effective: PermissionSet = self.permissions_at(path);
        if !effective.contains(permission) {
            return false;
        }
        if path.production && WRITE_PERMISSIONS.contains(permission) {
            return effective.contains(Permission::ProductionWrite);
        }
        true
    }

    /// Permissions at the principal's own organization scope (or platform permissions).
    pub fn own_scope_permissions(&self) -> PermissionSet {
        match self.organization_id {
            Some(org) => self.permissions_at(&ResourcePath::organization(org)),
            None => self.platform_permissions(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(role: Role, org: Option<Uuid>, grants: Vec<(Bundle, Scope)>) -> Principal {
        Principal {
            user_id: Uuid::now_v7(),
            session_id: Uuid::now_v7(),
            organization_id: org,
            role,
            username: "u".into(),
            display_name: "U".into(),
            grants: Grants::from_rows(grants),
        }
    }

    #[test]
    fn catalogue_round_trips() {
        assert_eq!(Permission::ALL.len(), 16);
        for p in Permission::ALL {
            assert_eq!(p.as_str().parse::<Permission>(), Ok(*p));
        }
        for b in Bundle::ALL {
            assert_eq!(b.as_str().parse::<Bundle>(), Ok(*b));
        }
        for r in Role::ALL {
            assert_eq!(r.as_str().parse::<Role>(), Ok(*r));
        }
    }

    #[test]
    fn super_admin_has_no_organization_permissions() {
        let org = Uuid::now_v7();
        let admin = principal(Role::PlatformSuperAdmin, None, vec![]);
        assert!(admin.has_platform_permission(Permission::PlatformAuditReadAll));
        let path = ResourcePath::organization(org);
        for p in Permission::ALL {
            assert!(!admin.allows(*p, &path), "{p}");
        }
    }

    #[test]
    fn org_admin_permissions_are_confined_to_own_organization() {
        let org = Uuid::now_v7();
        let other = Uuid::now_v7();
        let admin = principal(Role::OrganizationAdmin, Some(org), vec![]);
        assert!(admin.allows(
            Permission::OrganizationUsersManage,
            &ResourcePath::organization(org)
        ));
        assert!(!admin.allows(
            Permission::OrganizationUsersManage,
            &ResourcePath::organization(other)
        ));
        assert!(!admin.has_platform_permission(Permission::PlatformAuditReadAll));
        assert!(!admin.allows(
            Permission::QueryExecuteRead,
            &ResourcePath::organization(org)
        ));
    }

    #[test]
    fn developer_has_only_granted_bundles_and_no_management() {
        let org = Uuid::now_v7();
        let dev = principal(
            Role::Developer,
            Some(org),
            vec![
                (
                    Bundle::DatabaseRead,
                    Scope {
                        kind: ScopeType::Organization,
                        id: org,
                    },
                ),
                (
                    Bundle::BulkUpdate,
                    Scope {
                        kind: ScopeType::Organization,
                        id: org,
                    },
                ),
            ],
        );
        let path = ResourcePath::organization(org);
        assert!(dev.allows(Permission::QueryExecuteRead, &path));
        assert!(dev.allows(Permission::DataBulkUpdate, &path));
        assert!(!dev.allows(Permission::QueryExecuteWrite, &path));
        assert!(!dev.allows(Permission::OrganizationUsersManage, &path));
        assert!(!dev.allows(Permission::AuditRead, &path));
    }

    #[test]
    fn scoped_grants_do_not_leak_to_siblings() {
        let org = Uuid::now_v7();
        let (p1, p2) = (Uuid::now_v7(), Uuid::now_v7());
        let (e1, e2) = (Uuid::now_v7(), Uuid::now_v7());
        let dev = principal(
            Role::Developer,
            Some(org),
            vec![
                (
                    Bundle::DatabaseRead,
                    Scope {
                        kind: ScopeType::Project,
                        id: p1,
                    },
                ),
                (
                    Bundle::DatabaseWrite,
                    Scope {
                        kind: ScopeType::Environment,
                        id: e1,
                    },
                ),
            ],
        );
        let at = |project, environment| ResourcePath {
            organization: org,
            project: Some(project),
            environment: Some(environment),
            connection: None,
            production: false,
        };
        assert!(dev.allows(Permission::QueryExecuteRead, &at(p1, e2)));
        assert!(!dev.allows(Permission::QueryExecuteRead, &at(p2, e2)));
        assert!(dev.allows(Permission::DataUpdate, &at(p1, e1)));
        assert!(!dev.allows(Permission::DataUpdate, &at(p1, e2)));
        assert!(!dev.allows(
            Permission::QueryExecuteRead,
            &ResourcePath::organization(org)
        ));
    }

    #[test]
    fn production_writes_require_production_write_grant() {
        let org = Uuid::now_v7();
        let env = Uuid::now_v7();
        let prod = ResourcePath {
            organization: org,
            project: None,
            environment: Some(env),
            connection: None,
            production: true,
        };
        let writer = principal(
            Role::Developer,
            Some(org),
            vec![(
                Bundle::DatabaseWrite,
                Scope {
                    kind: ScopeType::Organization,
                    id: org,
                },
            )],
        );
        assert!(writer.allows(Permission::QueryExecuteRead, &prod));
        assert!(!writer.allows(Permission::QueryExecuteWrite, &prod));
        assert!(!writer.allows(Permission::DataUpdate, &prod));

        let prod_writer = principal(
            Role::Developer,
            Some(org),
            vec![
                (
                    Bundle::DatabaseWrite,
                    Scope {
                        kind: ScopeType::Organization,
                        id: org,
                    },
                ),
                (
                    Bundle::ProductionWrite,
                    Scope {
                        kind: ScopeType::Environment,
                        id: env,
                    },
                ),
            ],
        );
        assert!(prod_writer.allows(Permission::QueryExecuteWrite, &prod));
        // production.write alone grants no write capability.
        let only_prod = principal(
            Role::Developer,
            Some(org),
            vec![(
                Bundle::ProductionWrite,
                Scope {
                    kind: ScopeType::Organization,
                    id: org,
                },
            )],
        );
        assert!(!only_prod.allows(Permission::QueryExecuteWrite, &prod));
    }
}
