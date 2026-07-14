//! Role management for StellarGuard

use crate::admin;
use crate::errors::Error;
use crate::storage::{Storage, StorageKey};
use crate::types::{Permission, Role, MAX_PERMISSIONS_PER_ROLE, MAX_PAGE_LIMIT};
use soroban_sdk::{Address, Env, String, Vec};

/// Create a new role with permissions
pub fn create_role(
    env: &Env,
    admin: Address,
    role_name: String,
    permissions: Vec<Permission>,
    description: Option<String>,
) -> Result<(), Error> {
    admin.require_auth();

    // Verify caller is admin
    let contract_admin = admin::get_admin(env)?;
    if admin != contract_admin {
        return Err(Error::Unauthorized);
    }

    // Validate input
    if role_name.is_empty() {
        return Err(Error::EmptyString);
    }

    if permissions.len() > MAX_PERMISSIONS_PER_ROLE as usize {
        return Err(Error::TooManyPermissions);
    }

    // Check if role already exists
    if role_exists(env, role_name.clone()) {
        return Err(Error::RoleAlreadyExists);
    }

    let now = env.ledger().timestamp();

    // Create role
    let role = Role {
        name: role_name.clone(),
        permissions: permissions.clone(),
        description,
        created_at: now,
        updated_at: now,
        is_active: true,
        parent_role: None,
        member_count: 0,
    };

    // Store role
    Storage::put_persistent(env, StorageKey::Role(role_name.clone()), &role);

    // Add to role list
    let mut role_list: Vec<String> = Storage::get_persistent(env, &StorageKey::RoleList)
        .unwrap_or_else(|| Vec::new(env));
    role_list.push_back(role_name);
    Storage::put_persistent(env, StorageKey::RoleList, &role_list);

    // Initialize empty member list
    let empty_members: Vec<Address> = Vec::new(env);
    Storage::put_persistent(env, StorageKey::RoleMembers(role.name.clone()), &empty_members);

    Ok(())
}

/// Get a role by name
pub fn get_role(env: &Env, role_name: String) -> Result<Role, Error> {
    Storage::get_persistent::<Role>(env, &StorageKey::Role(role_name))
        .ok_or(Error::RoleNotFound)
}

/// List all roles with pagination
pub fn list_roles(env: &Env, limit: u32, offset: u32) -> Result<Vec<String>, Error> {
    let limit = std::cmp::min(limit, MAX_PAGE_LIMIT);

    let role_list: Vec<String> = Storage::get_persistent(env, &StorageKey::RoleList)
        .unwrap_or_else(|| Vec::new(env));

    if offset as usize >= role_list.len() {
        return Ok(Vec::new(env));
    }

    let end = std::cmp::min(offset as usize + limit as usize, role_list.len());
    let mut result = Vec::new(env);

    for i in offset as usize..end {
        if let Some(role_name) = role_list.get(i as u32) {
            result.push_back(role_name);
        }
    }

    Ok(result)
}

/// Check if a role exists
pub fn role_exists(env: &Env, role_name: String) -> bool {
    Storage::has_persistent(env, &StorageKey::Role(role_name))
}

/// Update role permissions
pub fn update_role_permissions(
    env: &Env,
    admin: Address,
    role_name: String,
    permissions: Vec<Permission>,
) -> Result<(), Error> {
    admin.require_auth();

    // Verify caller is admin
    let contract_admin = admin::get_admin(env)?;
    if admin != contract_admin {
        return Err(Error::Unauthorized);
    }

    if permissions.len() > MAX_PERMISSIONS_PER_ROLE as usize {
        return Err(Error::TooManyPermissions);
    }

    // Get existing role
    let mut role = get_role(env, role_name.clone())?;

    // Update permissions
    role.permissions = permissions;
    role.updated_at = env.ledger().timestamp();

    // Store updated role
    Storage::put_persistent(env, StorageKey::Role(role_name), &role);

    Ok(())
}

/// Delete a role
pub fn delete_role(env: &Env, admin: Address, role_name: String) -> Result<(), Error> {
    admin.require_auth();

    // Verify caller is admin
    let contract_admin = admin::get_admin(env)?;
    if admin != contract_admin {
        return Err(Error::Unauthorized);
    }

    // Get role
    let role = get_role(env, role_name.clone())?;

    // Cannot delete role with members
    if role.member_count > 0 {
        return Err(Error::RoleHasMembers);
    }

    // Remove role
    Storage::remove_persistent(env, &StorageKey::Role(role_name.clone()));

    // Remove from role list
    let mut role_list: Vec<String> = Storage::get_persistent(env, &StorageKey::RoleList)
        .unwrap_or_else(|| Vec::new(env));
    
    let mut new_list = Vec::new(env);
    for r in role_list.iter() {
        if r != role_name {
            new_list.push_back(r);
        }
    }
    Storage::put_persistent(env, StorageKey::RoleList, &new_list);

    // Remove members list
    Storage::remove_persistent(env, &StorageKey::RoleMembers(role_name));

    Ok(())
}

/// Get member count for a role
pub fn get_role_member_count(env: &Env, role_name: String) -> Result<u32, Error> {
    get_role(env, role_name).map(|role| role.member_count)
}

/// Get members with a specific role
pub fn get_role_members(
    env: &Env,
    role_name: String,
    limit: u32,
    offset: u32,
) -> Result<Vec<Address>, Error> {
    let limit = std::cmp::min(limit, MAX_PAGE_LIMIT);

    // Verify role exists
    let _ = get_role(env, role_name.clone())?;

    let members: Vec<Address> = Storage::get_persistent(env, &StorageKey::RoleMembers(role_name))
        .unwrap_or_else(|| Vec::new(env));

    if offset as usize >= members.len() {
        return Ok(Vec::new(env));
    }

    let end = std::cmp::min(offset as usize + limit as usize, members.len());
    let mut result = Vec::new(env);

    for i in offset as usize..end {
        if let Some(member) = members.get(i as u32) {
            result.push_back(member);
        }
    }

    Ok(result)
}

/// Set role inheritance (child role inherits from parent)
pub fn set_role_inheritance(
    env: &Env,
    admin: Address,
    child_role: String,
    parent_role: String,
) -> Result<(), Error> {
    admin.require_auth();

    // Verify caller is admin
    let contract_admin = admin::get_admin(env)?;
    if admin != contract_admin {
        return Err(Error::Unauthorized);
    }

    // Verify both roles exist
    let _ = get_role(env, child_role.clone())?;
    let _ = get_role(env, parent_role.clone())?;

    // Check for inheritance cycles
    if would_create_cycle(env, &child_role, &parent_role) {
        return Err(Error::InheritanceCycleDetected);
    }

    // Update child role's parent
    let mut child = get_role(env, child_role.clone())?;
    child.parent_role = Some(parent_role);
    child.updated_at = env.ledger().timestamp();
    Storage::put_persistent(env, StorageKey::Role(child_role), &child);

    Ok(())
}

/// Check if role inheritance exists
pub fn has_role_inheritance(
    env: &Env,
    child_role: String,
    parent_role: String,
) -> Result<bool, Error> {
    let role = get_role(env, child_role)?;
    Ok(role.parent_role.as_ref().map(|p| p == &parent_role).unwrap_or(false))
}

/// Remove role inheritance
pub fn remove_role_inheritance(
    env: &Env,
    admin: Address,
    child_role: String,
) -> Result<(), Error> {
    admin.require_auth();

    // Verify caller is admin
    let contract_admin = admin::get_admin(env)?;
    if admin != contract_admin {
        return Err(Error::Unauthorized);
    }

    // Update child role
    let mut child = get_role(env, child_role.clone())?;
    child.parent_role = None;
    child.updated_at = env.ledger().timestamp();
    Storage::put_persistent(env, StorageKey::Role(child_role), &child);

    Ok(())
}

/// Check if setting inheritance would create a cycle
fn would_create_cycle(env: &Env, child_role: &String, parent_role: &String) -> bool {
    // Check if parent inherits from child (would create a cycle)
    if let Ok(parent) = get_role(env, parent_role.clone()) {
        if let Some(ref grandparent) = parent.parent_role {
            if grandparent == child_role {
                return true;
            }
            // Recursively check
            return would_create_cycle(env, child_role, grandparent);
        }
    }
    false
}
