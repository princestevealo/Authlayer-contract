//! Error types for StellarGuard

use soroban_sdk::contracterror;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Error {
    // ========================================================================
    // INITIALIZATION & ADMIN
    // ========================================================================
    
    /// Contract already initialized
    AlreadyInitialized = 1,
    /// Contract not initialized
    NotInitialized = 2,
    /// Caller is not the admin
    Unauthorized = 3,
    /// Invalid admin address
    InvalidAdmin = 4,
    /// Admin transfer failed
    AdminTransferFailed = 5,

    // ========================================================================
    // ROLES
    // ========================================================================

    /// Role already exists
    RoleAlreadyExists = 10,
    /// Role does not exist
    RoleNotFound = 11,
    /// Role is inactive
    RoleInactive = 12,
    /// Cannot delete role with active members
    RoleHasMembers = 13,
    /// Too many roles for member
    TooManyRoles = 14,
    /// Permission not found in role
    PermissionNotInRole = 15,
    /// Role inheritance cycle detected
    InheritanceCycleDetected = 16,
    /// Parent role not found
    ParentRoleNotFound = 17,

    // ========================================================================
    // PERMISSIONS
    // ========================================================================

    /// Member does not have required permission
    PermissionDenied = 20,
    /// Permission already granted
    PermissionAlreadyGranted = 21,
    /// Permission not granted
    PermissionNotGranted = 22,
    /// Invalid permission
    InvalidPermission = 23,
    /// Too many permissions for role
    TooManyPermissions = 24,
    /// Permission expired
    PermissionExpired = 25,

    // ========================================================================
    // MEMBERSHIP
    // ========================================================================

    /// Member does not exist
    MemberNotFound = 30,
    /// Member already has role
    MemberAlreadyHasRole = 31,
    /// Member does not have role
    MemberDoesNotHaveRole = 32,
    /// Member role is expired
    MemberRoleExpired = 33,
    /// Member has no roles
    MemberHasNoRoles = 34,

    // ========================================================================
    // DELEGATION
    // ========================================================================

    /// Delegation not allowed
    DelegationNotAllowed = 40,
    /// Delegator does not have delegation rights
    NoDelegationRights = 41,
    /// Delegation rights not found
    DelegationRightsNotFound = 42,
    /// Cannot delegate to self
    CannotDelegateToSelf = 43,
    /// Delegation failed
    DelegationFailed = 44,

    // ========================================================================
    // ACCESS CONTROL
    // ========================================================================

    /// Access denied to resource
    AccessDenied = 50,
    /// Resource does not exist
    ResourceNotFound = 51,
    /// Invalid access policy
    InvalidAccessPolicy = 52,
    /// Access policy violation
    AccessPolicyViolation = 53,
    /// Resource already exists
    ResourceAlreadyExists = 54,

    // ========================================================================
    // INPUT VALIDATION
    // ========================================================================

    /// Invalid input parameter
    InvalidInput = 60,
    /// Empty string provided where non-empty expected
    EmptyString = 61,
    /// Invalid address
    InvalidAddress = 62,
    /// Invalid timestamp
    InvalidTimestamp = 63,
    /// Pagination offset out of range
    InvalidOffset = 64,
    /// Pagination limit out of range
    InvalidLimit = 65,

    // ========================================================================
    // STORAGE & LIMITS
    // ========================================================================

    /// Storage operation failed
    StorageError = 70,
    /// Storage limit exceeded
    StorageLimitExceeded = 71,
    /// Insufficient storage space
    InsufficientStorage = 72,
    /// Vector size exceeded
    VectorTooLarge = 73,

    // ========================================================================
    // AUDIT & LOGGING
    // ========================================================================

    /// Audit log entry failed
    AuditLogFailed = 80,
    /// Cannot retrieve audit history
    AuditHistoryNotFound = 81,

    // ========================================================================
    // GENERAL
    // ========================================================================

    /// Internal contract error
    InternalError = 90,
    /// Operation failed
    OperationFailed = 91,
    /// Invalid state transition
    InvalidStateTransition = 92,
    /// Batch operation partially failed
    BatchOperationFailed = 93,
}
