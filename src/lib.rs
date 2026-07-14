#![no_std]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

#[cfg(test)]
extern crate std;

mod admin;
mod errors;
mod events;
mod permissions;
mod roles;
mod storage;
mod validation;
pub mod types;

#[cfg(test)]
mod test;

use soroban_sdk::{contract, contractimpl, Address, Env, String, Vec};

use crate::errors::Error;
use crate::events::Events;
use crate::storage::Storage;
use crate::types::{
    Role, RolePermission, Permission, AccessPolicy, PermissionGrant, RoleMetadata,
    MembershipStatus,
};

/// StellarGuard - Role-Based Access Control Contract
/// 
/// A reusable Soroban smart contract that provides flexible role-based permissions
/// and access control management for Stellar applications.
#[contract]
pub struct StellarGuard;

#[contractimpl]
impl StellarGuard {
    // =========================================================================
    // INITIALIZATION & ADMIN
    // =========================================================================

    /// Initialize the contract with an admin address
    /// 
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `admin` - The initial administrator address
    /// 
    /// # Returns
    /// `Ok(())` if successful, `Err` otherwise
    pub fn initialize(env: Env, admin: Address) -> Result<(), Error> {
        admin::initialize(&env, admin)
    }

    /// Get the current contract admin
    pub fn get_admin(env: Env) -> Result<Address, Error> {
        admin::get_admin(&env)
    }

    /// Transfer admin rights to a new address
    pub fn transfer_admin(env: Env, current_admin: Address, new_admin: Address) -> Result<(), Error> {
        admin::transfer_admin(&env, current_admin, new_admin)
    }

    // =========================================================================
    // ROLE MANAGEMENT
    // =========================================================================

    /// Create a new role with specified permissions
    /// 
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `admin` - The admin address authorizing the role creation
    /// * `role_name` - Unique identifier for the role
    /// * `permissions` - Vector of permissions assigned to this role
    /// * `description` - Optional description of the role
    pub fn create_role(
        env: Env,
        admin: Address,
        role_name: String,
        permissions: Vec<Permission>,
        description: Option<String>,
    ) -> Result<(), Error> {
        roles::create_role(&env, admin, role_name, permissions, description)
    }

    /// Get details of a role
    pub fn get_role(env: Env, role_name: String) -> Result<Role, Error> {
        roles::get_role(&env, role_name)
    }

    /// List all roles in the contract
    pub fn list_roles(env: Env, limit: u32, offset: u32) -> Result<Vec<String>, Error> {
        roles::list_roles(&env, limit, offset)
    }

    /// Update an existing role's permissions
    pub fn update_role_permissions(
        env: Env,
        admin: Address,
        role_name: String,
        permissions: Vec<Permission>,
    ) -> Result<(), Error> {
        roles::update_role_permissions(&env, admin, role_name, permissions)
    }

    /// Delete a role
    pub fn delete_role(env: Env, admin: Address, role_name: String) -> Result<(), Error> {
        roles::delete_role(&env, admin, role_name)
    }

    /// Check if a role exists
    pub fn role_exists(env: Env, role_name: String) -> bool {
        roles::role_exists(&env, role_name)
    }

    // =========================================================================
    // PERMISSION MANAGEMENT
    // =========================================================================

    /// Grant a role to a member (assign address to role)
    pub fn grant_role(
        env: Env,
        admin: Address,
        member: Address,
        role_name: String,
    ) -> Result<(), Error> {
        permissions::grant_role(&env, admin, member, role_name)
    }

    /// Revoke a role from a member
    pub fn revoke_role(
        env: Env,
        admin: Address,
        member: Address,
        role_name: String,
    ) -> Result<(), Error> {
        permissions::revoke_role(&env, admin, member, role_name)
    }

    /// Check if a member has a specific role
    pub fn has_role(env: Env, member: Address, role_name: String) -> Result<bool, Error> {
        permissions::has_role(&env, member, role_name)
    }

    /// Get all roles for a member
    pub fn get_member_roles(env: Env, member: Address) -> Result<Vec<String>, Error> {
        permissions::get_member_roles(&env, member)
    }

    /// Check if a member has a specific permission
    pub fn has_permission(
        env: Env,
        member: Address,
        permission: Permission,
    ) -> Result<bool, Error> {
        permissions::has_permission(&env, member, permission)
    }

    /// Grant a direct permission to a member (bypass role)
    pub fn grant_permission(
        env: Env,
        admin: Address,
        member: Address,
        permission: Permission,
    ) -> Result<(), Error> {
        permissions::grant_permission(&env, admin, member, permission)
    }

    /// Revoke a direct permission from a member
    pub fn revoke_permission(
        env: Env,
        admin: Address,
        member: Address,
        permission: Permission,
    ) -> Result<(), Error> {
        permissions::revoke_permission(&env, admin, member, permission)
    }

    /// Check if member has ANY of the provided permissions
    pub fn has_any_permission(
        env: Env,
        member: Address,
        permissions: Vec<Permission>,
    ) -> Result<bool, Error> {
        permissions::has_any_permission(&env, member, permissions)
    }

    /// Check if member has ALL of the provided permissions
    pub fn has_all_permissions(
        env: Env,
        member: Address,
        permissions: Vec<Permission>,
    ) -> Result<bool, Error> {
        permissions::has_all_permissions(&env, member, permissions)
    }

    // =========================================================================
    // ACCESS CONTROL
    // =========================================================================

    /// Set access policy for a resource
    pub fn set_access_policy(
        env: Env,
        admin: Address,
        resource_id: String,
        policy: AccessPolicy,
    ) -> Result<(), Error> {
        validation::set_access_policy(&env, admin, resource_id, policy)
    }

    /// Get access policy for a resource
    pub fn get_access_policy(env: Env, resource_id: String) -> Result<AccessPolicy, Error> {
        validation::get_access_policy(&env, resource_id)
    }

    /// Check if member can access a resource
    pub fn can_access_resource(
        env: Env,
        member: Address,
        resource_id: String,
    ) -> Result<bool, Error> {
        validation::can_access_resource(&env, member, resource_id)
    }

    // =========================================================================
    // DELEGATION
    // =========================================================================

    /// Grant member the ability to delegate a role to others
    pub fn grant_delegation_rights(
        env: Env,
        admin: Address,
        delegator: Address,
        role_name: String,
    ) -> Result<(), Error> {
        permissions::grant_delegation_rights(&env, admin, delegator, role_name)
    }

    /// Revoke delegation rights
    pub fn revoke_delegation_rights(
        env: Env,
        admin: Address,
        delegator: Address,
        role_name: String,
    ) -> Result<(), Error> {
        permissions::revoke_delegation_rights(&env, admin, delegator, role_name)
    }

    /// Check if member can delegate a specific role
    pub fn can_delegate_role(
        env: Env,
        delegator: Address,
        role_name: String,
    ) -> Result<bool, Error> {
        permissions::can_delegate_role(&env, delegator, role_name)
    }

    /// Member delegates a role to another address
    pub fn delegate_role(
        env: Env,
        delegator: Address,
        delegate: Address,
        role_name: String,
    ) -> Result<(), Error> {
        permissions::delegate_role(&env, delegator, delegate, role_name)
    }

    // =========================================================================
    // QUERYING & STATS
    // =========================================================================

    /// Get count of members with a specific role
    pub fn get_role_member_count(env: Env, role_name: String) -> Result<u32, Error> {
        roles::get_role_member_count(&env, role_name)
    }

    /// List members with a specific role
    pub fn get_role_members(
        env: Env,
        role_name: String,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<Address>, Error> {
        roles::get_role_members(&env, role_name, limit, offset)
    }

    /// Get global permission statistics
    pub fn get_contract_stats(env: Env) -> Result<String, Error> {
        permissions::get_contract_stats(&env)
    }

    /// Verify a member's access level for audit purposes
    pub fn verify_member_access(
        env: Env,
        member: Address,
    ) -> Result<Vec<String>, Error> {
        permissions::verify_member_access(&env, member)
    }

    // =========================================================================
    // BATCH OPERATIONS
    // =========================================================================

    /// Grant multiple roles to a member in one transaction
    pub fn grant_roles_batch(
        env: Env,
        admin: Address,
        member: Address,
        role_names: Vec<String>,
    ) -> Result<(), Error> {
        permissions::grant_roles_batch(&env, admin, member, role_names)
    }

    /// Revoke multiple roles from a member in one transaction
    pub fn revoke_roles_batch(
        env: Env,
        admin: Address,
        member: Address,
        role_names: Vec<String>,
    ) -> Result<(), Error> {
        permissions::revoke_roles_batch(&env, admin, member, role_names)
    }

    /// Grant a role to multiple members
    pub fn grant_role_to_members(
        env: Env,
        admin: Address,
        members: Vec<Address>,
        role_name: String,
    ) -> Result<(), Error> {
        permissions::grant_role_to_members(&env, admin, members, role_name)
    }

    // =========================================================================
    // ROLE EXPIRY (Time-based roles)
    // =========================================================================

    /// Grant a role with an expiration timestamp
    pub fn grant_role_with_expiry(
        env: Env,
        admin: Address,
        member: Address,
        role_name: String,
        expires_at: u64,
    ) -> Result<(), Error> {
        permissions::grant_role_with_expiry(&env, admin, member, role_name, expires_at)
    }

    /// Get the expiration time for a member's role
    pub fn get_role_expiry(
        env: Env,
        member: Address,
        role_name: String,
    ) -> Result<Option<u64>, Error> {
        permissions::get_role_expiry(&env, member, role_name)
    }

    /// Check if a member's role has expired
    pub fn is_role_expired(
        env: Env,
        member: Address,
        role_name: String,
    ) -> Result<bool, Error> {
        permissions::is_role_expired(&env, member, role_name)
    }

    /// Cleanup expired roles for a member
    pub fn cleanup_expired_roles(env: Env, member: Address) -> Result<(), Error> {
        permissions::cleanup_expired_roles(&env, member)
    }

    // =========================================================================
    // HIERARCHICAL ROLES
    // =========================================================================

    /// Set a role as having the permissions of another role (inheritance)
    pub fn set_role_inheritance(
        env: Env,
        admin: Address,
        child_role: String,
        parent_role: String,
    ) -> Result<(), Error> {
        roles::set_role_inheritance(&env, admin, child_role, parent_role)
    }

    /// Check if a role inherits from another role
    pub fn has_role_inheritance(
        env: Env,
        child_role: String,
        parent_role: String,
    ) -> Result<bool, Error> {
        roles::has_role_inheritance(&env, child_role, parent_role)
    }

    /// Remove role inheritance
    pub fn remove_role_inheritance(
        env: Env,
        admin: Address,
        child_role: String,
    ) -> Result<(), Error> {
        roles::remove_role_inheritance(&env, admin, child_role)
    }
}
