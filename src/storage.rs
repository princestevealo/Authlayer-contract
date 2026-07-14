//! Storage helpers for StellarGuard
//!
//! Single point of contact between contract logic and on-chain storage.

use crate::types::{
    AccessPolicy, AuditEntry, DelegationRights, Permission, PermissionGrant, ResourceAccess,
    Role, RoleMetadata, ContractStats, DEFAULT_TTL_LEDGERS, LEDGERS_PER_DAY,
};
use soroban_sdk::{contracttype, Address, Env, String, Vec};

#[contracttype]
pub enum StorageKey {
    /// Contract admin address
    Admin,
    /// Flag indicating if contract is initialized
    Initialized,
    
    // Roles
    /// Role data keyed by role name
    Role(String),
    /// List of all role names
    RoleList,
    /// Role members: role_name -> Vec<Address>
    RoleMembers(String),
    /// Member's roles: Address -> Vec<String>
    MemberRoles(Address),
    
    // Permissions
    /// Direct permissions granted: (Address, Permission) -> PermissionGrant
    Permission(Address, String), // Encode permission as string
    /// Member's direct permissions: Address -> Vec<String>
    MemberPermissions(Address),
    /// Role permissions: (String, String) -> bool
    RolePermission(String, String),
    
    // Delegation
    /// Delegation rights: (Address, String) -> DelegationRights
    DelegationRights(Address, String),
    /// Delegator's delegation rights: Address -> Vec<String>
    DelegatorRights(Address),
    
    // Role Metadata
    /// Role assignment metadata: (Address, String) -> RoleMetadata
    RoleMetadata(Address, String),
    
    // Access Control
    /// Resource access policies: String -> AccessPolicy
    ResourcePolicy(String),
    /// List of all resources
    ResourceList,
    /// Resource owner: String -> Address
    ResourceOwner(String),
    
    // Audit & History
    /// Audit log entries
    AuditLog,
    /// Audit log for specific subject
    AuditLogSubject(String),
    
    // Role Inheritance
    /// Parent role for a child role: String -> Option<String>
    RoleParent(String),
    
    // Statistics
    /// Contract-wide statistics
    Stats,
}

pub struct Storage;

impl Storage {
    /// Set default TTL for a storage entry
    pub fn set_default_ttl(env: &Env) {
        let ttl = DEFAULT_TTL_LEDGERS;
        env.storage().instance().extend_ttl(ttl, ttl);
    }

    /// Extend TTL for temporary storage
    pub fn set_temp_ttl(env: &Env) {
        let ttl = 7 * LEDGERS_PER_DAY; // 7 days
        env.storage().temporary().extend_ttl(ttl, ttl);
    }

    /// Put a value in persistent storage
    pub fn put_persistent<T: soroban_sdk::TryFromVal<soroban_sdk::Val>>(
        env: &Env,
        key: StorageKey,
        value: &T,
    ) {
        env.storage().persistent().set(&key, value);
        Self::set_default_ttl(env);
    }

    /// Get a value from persistent storage
    pub fn get_persistent<T: soroban_sdk::TryFromVal<soroban_sdk::Val> + Clone>(
        env: &Env,
        key: &StorageKey,
    ) -> Option<T> {
        env.storage().persistent().get(key)
    }

    /// Remove a value from persistent storage
    pub fn remove_persistent(env: &Env, key: &StorageKey) {
        env.storage().persistent().remove(key);
    }

    /// Check if a key exists in persistent storage
    pub fn has_persistent(env: &Env, key: &StorageKey) -> bool {
        env.storage().persistent().has(key)
    }

    /// Put a value in temporary storage
    pub fn put_temporary<T: soroban_sdk::TryFromVal<soroban_sdk::Val>>(
        env: &Env,
        key: StorageKey,
        value: &T,
    ) {
        env.storage().temporary().set(&key, value);
        Self::set_temp_ttl(env);
    }

    /// Get a value from temporary storage
    pub fn get_temporary<T: soroban_sdk::TryFromVal<soroban_sdk::Val> + Clone>(
        env: &Env,
        key: &StorageKey,
    ) -> Option<T> {
        env.storage().temporary().get(key)
    }

    /// Remove a value from temporary storage
    pub fn remove_temporary(env: &Env, key: &StorageKey) {
        env.storage().temporary().remove(key);
    }
}
