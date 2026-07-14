//! Permission and membership management for StellarGuard

use crate::admin;
use crate::errors::Error;
use crate::roles;
use crate::storage::{Storage, StorageKey};
use crate::types::{
    Permission, RoleMetadata, PermissionGrant, MAX_ROLES_PER_MEMBER, MAX_PAGE_LIMIT,
};
use soroban_sdk::{Address, Env, String, Vec};

// ============================================================================
// ROLE ASSIGNMENT
// ============================================================================

/// Grant a role to a member
pub fn grant_role(
    env: &Env,
    admin: Address,
    member: Address,
    role_name: String,
) -> Result<(), Error> {
    admin.require_auth();

    // Verify caller is admin
    let contract_admin = admin::get_admin(env)?;
    if admin != contract_admin {
        return Err(Error::Unauthorized);
    }

    // Verify role exists
    let _ = roles::get_role(env, role_name.clone())?;

    // Check if member already has role
    if has_role(env, member.clone(), role_name.clone()).unwrap_or(false) {
        return Err(Error::MemberAlreadyHasRole);
    }

    let now = env.ledger().timestamp();

    // Add role to member's roles
    let mut member_roles: Vec<String> = Storage::get_persistent(env, &StorageKey::MemberRoles(member.clone()))
        .unwrap_or_else(|| Vec::new(env));

    if member_roles.len() as u32 >= MAX_ROLES_PER_MEMBER {
        return Err(Error::TooManyRoles);
    }

    member_roles.push_back(role_name.clone());
    Storage::put_persistent(env, StorageKey::MemberRoles(member.clone()), &member_roles);

    // Store role metadata
    let metadata = RoleMetadata {
        role: role_name.clone(),
        assigned_at: now,
        expires_at: None,
        can_delegate: false,
    };
    Storage::put_persistent(
        env,
        StorageKey::RoleMetadata(member.clone(), role_name.clone()),
        &metadata,
    );

    // Add member to role's member list
    let mut role_members: Vec<Address> = Storage::get_persistent(env, &StorageKey::RoleMembers(role_name.clone()))
        .unwrap_or_else(|| Vec::new(env));
    role_members.push_back(member);
    Storage::put_persistent(env, StorageKey::RoleMembers(role_name.clone()), &role_members);

    // Update role member count
    let mut role = roles::get_role(env, role_name)?;
    role.member_count = role.member_count.saturating_add(1);
    Storage::put_persistent(env, StorageKey::Role(role.name.clone()), &role);

    Ok(())
}

/// Revoke a role from a member
pub fn revoke_role(
    env: &Env,
    admin: Address,
    member: Address,
    role_name: String,
) -> Result<(), Error> {
    admin.require_auth();

    // Verify caller is admin
    let contract_admin = admin::get_admin(env)?;
    if admin != contract_admin {
        return Err(Error::Unauthorized);
    }

    // Verify member has role
    if !has_role(env, member.clone(), role_name.clone()).unwrap_or(false) {
        return Err(Error::MemberDoesNotHaveRole);
    }

    // Remove role from member's roles
    let mut member_roles: Vec<String> = Storage::get_persistent(env, &StorageKey::MemberRoles(member.clone()))
        .unwrap_or_else(|| Vec::new(env));

    let mut new_roles = Vec::new(env);
    for r in member_roles.iter() {
        if r != role_name {
            new_roles.push_back(r);
        }
    }
    Storage::put_persistent(env, StorageKey::MemberRoles(member.clone()), &new_roles);

    // Remove metadata
    Storage::remove_persistent(env, &StorageKey::RoleMetadata(member.clone(), role_name.clone()));

    // Remove from role's member list
    let mut role_members: Vec<Address> = Storage::get_persistent(env, &StorageKey::RoleMembers(role_name.clone()))
        .unwrap_or_else(|| Vec::new(env));

    let mut new_members = Vec::new(env);
    for m in role_members.iter() {
        if m != member {
            new_members.push_back(m);
        }
    }
    Storage::put_persistent(env, StorageKey::RoleMembers(role_name.clone()), &new_members);

    // Update role member count
    let mut role = roles::get_role(env, role_name)?;
    role.member_count = role.member_count.saturating_sub(1);
    Storage::put_persistent(env, StorageKey::Role(role.name.clone()), &role);

    Ok(())
}

/// Check if a member has a specific role
pub fn has_role(env: &Env, member: Address, role_name: String) -> Result<bool, Error> {
    let member_roles: Vec<String> = Storage::get_persistent(env, &StorageKey::MemberRoles(member))
        .unwrap_or_else(|| Vec::new(env));

    // Check direct role assignment
    for r in member_roles.iter() {
        if r == role_name {
            // Check if role is expired
            if let Ok(metadata) = get_role_metadata(env, member.clone(), role_name.clone()) {
                if let Some(expires_at) = metadata.expires_at {
                    let now = env.ledger().timestamp();
                    if now > expires_at {
                        return Ok(false); // Role expired
                    }
                }
            }
            return Ok(true);
        }
    }

    // Check inherited roles
    if let Ok(role) = roles::get_role(env, role_name.clone()) {
        if let Some(parent_role) = role.parent_role {
            return has_role(env, member, parent_role);
        }
    }

    Ok(false)
}

/// Get all roles for a member
pub fn get_member_roles(env: &Env, member: Address) -> Result<Vec<String>, Error> {
    Storage::get_persistent::<Vec<String>>(env, &StorageKey::MemberRoles(member))
        .ok_or(Error::MemberHasNoRoles)
}

// ============================================================================
// PERMISSION CHECKING
// ============================================================================

/// Check if a member has a specific permission (via roles or direct)
pub fn has_permission(env: &Env, member: Address, permission: Permission) -> Result<bool, Error> {
    // Check direct permissions
    let perm_string = permission_to_string(&permission);
    if let Some(_grant) = Storage::get_persistent::<PermissionGrant>(
        env,
        &StorageKey::Permission(member.clone(), perm_string.clone()),
    ) {
        return Ok(true);
    }

    // Check role permissions
    let member_roles: Vec<String> = Storage::get_persistent(env, &StorageKey::MemberRoles(member.clone()))
        .unwrap_or_else(|| Vec::new(env));

    for role_name in member_roles.iter() {
        if let Ok(role) = roles::get_role(env, role_name.clone()) {
            // Check if role is expired
            if let Ok(metadata) = get_role_metadata(env, member.clone(), role_name.clone()) {
                if let Some(expires_at) = metadata.expires_at {
                    let now = env.ledger().timestamp();
                    if now > expires_at {
                        continue; // Skip expired role
                    }
                }
            }

            for perm in role.permissions.iter() {
                if perm == permission {
                    return Ok(true);
                }
            }

            // Check inherited role permissions
            if let Some(parent_role) = role.parent_role {
                if has_permission(env, member.clone(), permission.clone()).unwrap_or(false) {
                    return Ok(true);
                }
            }
        }
    }

    Ok(false)
}

/// Grant a direct permission to a member
pub fn grant_permission(
    env: &Env,
    admin: Address,
    member: Address,
    permission: Permission,
) -> Result<(), Error> {
    admin.require_auth();

    let contract_admin = admin::get_admin(env)?;
    if admin != contract_admin {
        return Err(Error::Unauthorized);
    }

    let now = env.ledger().timestamp();
    let perm_string = permission_to_string(&permission);

    let grant = PermissionGrant {
        member: member.clone(),
        permission: permission.clone(),
        granted_at: now,
        expires_at: None,
        granted_by: admin,
    };

    Storage::put_persistent(env, StorageKey::Permission(member, perm_string), &grant);

    Ok(())
}

/// Revoke a direct permission from a member
pub fn revoke_permission(
    env: &Env,
    admin: Address,
    member: Address,
    permission: Permission,
) -> Result<(), Error> {
    admin.require_auth();

    let contract_admin = admin::get_admin(env)?;
    if admin != contract_admin {
        return Err(Error::Unauthorized);
    }

    let perm_string = permission_to_string(&permission);
    Storage::remove_persistent(env, &StorageKey::Permission(member, perm_string));

    Ok(())
}

/// Check if member has ANY of the provided permissions
pub fn has_any_permission(
    env: &Env,
    member: Address,
    permissions: Vec<Permission>,
) -> Result<bool, Error> {
    for permission in permissions.iter() {
        if has_permission(env, member.clone(), permission)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Check if member has ALL of the provided permissions
pub fn has_all_permissions(
    env: &Env,
    member: Address,
    permissions: Vec<Permission>,
) -> Result<bool, Error> {
    for permission in permissions.iter() {
        if !has_permission(env, member.clone(), permission)? {
            return Ok(false);
        }
    }
    Ok(true)
}

// ============================================================================
// DELEGATION
// ============================================================================

/// Grant delegation rights to a member
pub fn grant_delegation_rights(
    env: &Env,
    admin: Address,
    delegator: Address,
    role_name: String,
) -> Result<(), Error> {
    admin.require_auth();

    let contract_admin = admin::get_admin(env)?;
    if admin != contract_admin {
        return Err(Error::Unauthorized);
    }

    // Verify role exists
    let _ = roles::get_role(env, role_name.clone())?;

    let now = env.ledger().timestamp();
    let rights = crate::types::DelegationRights {
        delegator: delegator.clone(),
        role: role_name.clone(),
        granted_at: now,
        expires_at: None,
    };

    Storage::put_persistent(
        env,
        StorageKey::DelegationRights(delegator.clone(), role_name.clone()),
        &rights,
    );

    Ok(())
}

/// Revoke delegation rights
pub fn revoke_delegation_rights(
    env: &Env,
    admin: Address,
    delegator: Address,
    role_name: String,
) -> Result<(), Error> {
    admin.require_auth();

    let contract_admin = admin::get_admin(env)?;
    if admin != contract_admin {
        return Err(Error::Unauthorized);
    }

    Storage::remove_persistent(env, &StorageKey::DelegationRights(delegator, role_name));

    Ok(())
}

/// Check if member can delegate a role
pub fn can_delegate_role(env: &Env, delegator: Address, role_name: String) -> Result<bool, Error> {
    let has_rights = Storage::has_persistent(env, &StorageKey::DelegationRights(delegator, role_name));
    Ok(has_rights)
}

/// Member delegates a role to another address
pub fn delegate_role(
    env: &Env,
    delegator: Address,
    delegate: Address,
    role_name: String,
) -> Result<(), Error> {
    delegator.require_auth();

    // Check delegation rights
    if !can_delegate_role(env, delegator.clone(), role_name.clone())? {
        return Err(Error::NoDelegationRights);
    }

    if delegator == delegate {
        return Err(Error::CannotDelegateToSelf);
    }

    // Grant role to delegate
    grant_role(env, delegator, delegate, role_name)?;

    Ok(())
}

// ============================================================================
// ROLE EXPIRY
// ============================================================================

/// Grant a role with expiration
pub fn grant_role_with_expiry(
    env: &Env,
    admin: Address,
    member: Address,
    role_name: String,
    expires_at: u64,
) -> Result<(), Error> {
    admin.require_auth();

    let contract_admin = admin::get_admin(env)?;
    if admin != contract_admin {
        return Err(Error::Unauthorized);
    }

    // First grant the role normally
    grant_role(env, admin, member.clone(), role_name.clone())?;

    // Update metadata with expiry
    let now = env.ledger().timestamp();
    let metadata = RoleMetadata {
        role: role_name.clone(),
        assigned_at: now,
        expires_at: Some(expires_at),
        can_delegate: false,
    };

    Storage::put_persistent(
        env,
        StorageKey::RoleMetadata(member, role_name),
        &metadata,
    );

    Ok(())
}

/// Get role expiry for a member
pub fn get_role_expiry(
    env: &Env,
    member: Address,
    role_name: String,
) -> Result<Option<u64>, Error> {
    get_role_metadata(env, member, role_name).map(|m| m.expires_at)
}

/// Check if role is expired
pub fn is_role_expired(
    env: &Env,
    member: Address,
    role_name: String,
) -> Result<bool, Error> {
    let metadata = get_role_metadata(env, member, role_name)?;
    if let Some(expires_at) = metadata.expires_at {
        let now = env.ledger().timestamp();
        Ok(now > expires_at)
    } else {
        Ok(false)
    }
}

/// Cleanup expired roles
pub fn cleanup_expired_roles(env: &Env, member: Address) -> Result<(), Error> {
    let member_roles: Vec<String> = Storage::get_persistent(env, &StorageKey::MemberRoles(member.clone()))
        .unwrap_or_else(|| Vec::new(env));

    let now = env.ledger().timestamp();
    let mut new_roles = Vec::new(env);

    for role_name in member_roles.iter() {
        if let Ok(metadata) = get_role_metadata(env, member.clone(), role_name.clone()) {
            if let Some(expires_at) = metadata.expires_at {
                if now <= expires_at {
                    new_roles.push_back(role_name);
                } else {
                    // Remove expired role
                    Storage::remove_persistent(env, &StorageKey::RoleMetadata(member.clone(), role_name.clone()));
                }
            } else {
                new_roles.push_back(role_name);
            }
        }
    }

    Storage::put_persistent(env, StorageKey::MemberRoles(member), &new_roles);

    Ok(())
}

// ============================================================================
// BATCH OPERATIONS
// ============================================================================

/// Grant multiple roles to a member
pub fn grant_roles_batch(
    env: &Env,
    admin: Address,
    member: Address,
    role_names: Vec<String>,
) -> Result<(), Error> {
    for role_name in role_names.iter() {
        grant_role(env, admin.clone(), member.clone(), role_name)?;
    }
    Ok(())
}

/// Revoke multiple roles from a member
pub fn revoke_roles_batch(
    env: &Env,
    admin: Address,
    member: Address,
    role_names: Vec<String>,
) -> Result<(), Error> {
    for role_name in role_names.iter() {
        revoke_role(env, admin.clone(), member.clone(), role_name)?;
    }
    Ok(())
}

/// Grant a role to multiple members
pub fn grant_role_to_members(
    env: &Env,
    admin: Address,
    members: Vec<Address>,
    role_name: String,
) -> Result<(), Error> {
    for member in members.iter() {
        grant_role(env, admin.clone(), member, role_name.clone())?;
    }
    Ok(())
}

// ============================================================================
// QUERIES & STATS
// ============================================================================

/// Get contract statistics
pub fn get_contract_stats(env: &Env) -> Result<String, Error> {
    // This would return serialized stats
    // For now, return a simple placeholder
    Ok(String::from_str(env, "stats"))
}

/// Verify a member's access level
pub fn verify_member_access(env: &Env, member: Address) -> Result<Vec<String>, Error> {
    let roles = get_member_roles(env, member)?;
    Ok(roles)
}

// ============================================================================
// HELPERS
// ============================================================================

fn permission_to_string(permission: &Permission) -> String {
    match permission {
        Permission::Read => String::from_str(&soroban_sdk::Env::default(), "read"),
        Permission::Write => String::from_str(&soroban_sdk::Env::default(), "write"),
        Permission::Delete => String::from_str(&soroban_sdk::Env::default(), "delete"),
        Permission::Execute => String::from_str(&soroban_sdk::Env::default(), "execute"),
        Permission::ManageMembers => String::from_str(&soroban_sdk::Env::default(), "manage_members"),
        Permission::ManageRoles => String::from_str(&soroban_sdk::Env::default(), "manage_roles"),
        Permission::ManagePermissions => String::from_str(&soroban_sdk::Env::default(), "manage_permissions"),
        Permission::Approve => String::from_str(&soroban_sdk::Env::default(), "approve"),
        Permission::Custom(s) => s.clone(),
    }
}

fn get_role_metadata(
    env: &Env,
    member: Address,
    role_name: String,
) -> Result<RoleMetadata, Error> {
    Storage::get_persistent(env, &StorageKey::RoleMetadata(member, role_name))
        .ok_or(Error::MemberDoesNotHaveRole)
}
