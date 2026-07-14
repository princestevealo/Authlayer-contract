//! Shared data types for StellarGuard - Role-Based Access Control Contract

use soroban_sdk::{contracttype, Address, String, Vec};

pub use crate::errors::Error;

// ============================================================================
// PERMISSIONS & ROLES
// ============================================================================

/// Represents a permission that can be granted to roles or members
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Permission {
    /// Read access to resources
    Read,
    /// Write/modify resources
    Write,
    /// Delete resources
    Delete,
    /// Execute functions
    Execute,
    /// Manage users/members
    ManageMembers,
    /// Manage roles
    ManageRoles,
    /// Manage permissions
    ManagePermissions,
    /// Approve/authorize actions
    Approve,
    /// Custom permission string (for extensibility)
    Custom(String),
}

/// Represents a role in the access control system
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Role {
    /// Unique identifier for the role
    pub name: String,
    /// Permissions assigned to this role
    pub permissions: Vec<Permission>,
    /// Optional description
    pub description: Option<String>,
    /// Creation timestamp
    pub created_at: u64,
    /// Updated timestamp
    pub updated_at: u64,
    /// Whether this role is active
    pub is_active: bool,
    /// Optional parent role for inheritance
    pub parent_role: Option<String>,
    /// Member count
    pub member_count: u32,
}

/// Metadata about a role assignment to a member
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoleMetadata {
    /// The role name
    pub role: String,
    /// Timestamp when assigned
    pub assigned_at: u64,
    /// Optional expiration timestamp
    pub expires_at: Option<u64>,
    /// Can this member delegate this role to others
    pub can_delegate: bool,
}

/// A permission grant to a specific member
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PermissionGrant {
    /// The member address
    pub member: Address,
    /// The permission granted
    pub permission: Permission,
    /// Timestamp when granted
    pub granted_at: u64,
    /// Optional expiration
    pub expires_at: Option<u64>,
    /// Who granted this permission
    pub granted_by: Address,
}

/// Role permission with metadata
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RolePermission {
    /// Role name
    pub role: String,
    /// Permission
    pub permission: Permission,
}

// ============================================================================
// ACCESS CONTROL & POLICIES
// ============================================================================

/// Membership status for a member in a role
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MembershipStatus {
    /// Member is active
    Active,
    /// Member is inactive but role still exists
    Inactive,
    /// Member's role has expired
    Expired,
    /// Member is pending approval
    Pending,
}

/// Access control policy for a resource
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AccessPolicy {
    /// No restrictions, everyone can access
    Public,
    /// Only authenticated members can access
    Authenticated,
    /// Specific roles can access
    RoleBased(Vec<String>),
    /// Specific permissions required
    PermissionBased(Vec<Permission>),
    /// Whitelist of specific addresses
    Whitelist(Vec<Address>),
    /// Complex policy requiring multiple conditions
    Custom(String),
}

/// Resource access record for audit purposes
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceAccess {
    /// Resource identifier
    pub resource_id: String,
    /// Access policy
    pub policy: AccessPolicy,
    /// Owner of the resource
    pub owner: Address,
    /// Creation timestamp
    pub created_at: u64,
    /// Last updated timestamp
    pub updated_at: u64,
}

// ============================================================================
// DELEGATION
// ============================================================================

/// Delegation rights grant
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DelegationRights {
    /// The delegator address
    pub delegator: Address,
    /// The role they can delegate
    pub role: String,
    /// Timestamp when granted
    pub granted_at: u64,
    /// Optional expiration
    pub expires_at: Option<u64>,
}

// ============================================================================
// AUDIT & LOGGING
// ============================================================================

/// Audit log entry for tracking access control changes
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuditAction {
    /// Role was created
    RoleCreated,
    /// Role was updated
    RoleUpdated,
    /// Role was deleted
    RoleDeleted,
    /// Role granted to member
    RoleGranted,
    /// Role revoked from member
    RoleRevoked,
    /// Permission granted directly
    PermissionGranted,
    /// Permission revoked directly
    PermissionRevoked,
    /// Delegation rights granted
    DelegationGranted,
    /// Delegation was executed
    DelegationExecuted,
    /// Access policy changed
    PolicyUpdated,
    /// Admin transferred
    AdminTransferred,
}

/// Audit log entry
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditEntry {
    /// Action taken
    pub action: AuditAction,
    /// Actor who performed the action
    pub actor: Address,
    /// Primary subject (role, member, etc.)
    pub subject: String,
    /// Additional context
    pub context: Option<String>,
    /// Timestamp
    pub timestamp: u64,
}

// ============================================================================
// STATISTICS & QUERIES
// ============================================================================

/// Contract-wide statistics
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContractStats {
    /// Total number of roles
    pub total_roles: u32,
    /// Total number of members with roles
    pub total_members: u32,
    /// Total number of direct permissions
    pub total_permissions: u32,
    /// Total number of resources
    pub total_resources: u32,
    /// Total audit log entries
    pub total_audit_entries: u32,
}

// ============================================================================
// CONSTANTS
// ============================================================================

/// Default TTL for persistent storage entries, in ledgers (30 days)
pub const DEFAULT_TTL_LEDGERS: u32 = 30 * 17_280; // ~30 days

/// Number of ledgers per day on Stellar
pub const LEDGERS_PER_DAY: u32 = 17_280;

/// Maximum roles per member
pub const MAX_ROLES_PER_MEMBER: u32 = 100;

/// Maximum permissions per role
pub const MAX_PERMISSIONS_PER_ROLE: u32 = 50;

/// Maximum members per role (for pagination)
pub const MAX_PAGE_SIZE: u32 = 100;

/// Default page offset
pub const DEFAULT_PAGE_OFFSET: u32 = 0;

/// Default page limit
pub const DEFAULT_PAGE_LIMIT: u32 = 20;
