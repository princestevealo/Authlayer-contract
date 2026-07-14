//! Validation and access control for StellarGuard

use crate::admin;
use crate::errors::Error;
use crate::permissions;
use crate::storage::{Storage, StorageKey};
use crate::types::{AccessPolicy, ResourceAccess};
use soroban_sdk::{Address, Env, String};

/// Set an access policy for a resource
pub fn set_access_policy(
    env: &Env,
    admin: Address,
    resource_id: String,
    policy: AccessPolicy,
) -> Result<(), Error> {
    admin.require_auth();

    let contract_admin = admin::get_admin(env)?;
    if admin != contract_admin {
        return Err(Error::Unauthorized);
    }

    let now = env.ledger().timestamp();
    let resource = ResourceAccess {
        resource_id: resource_id.clone(),
        policy,
        owner: admin,
        created_at: now,
        updated_at: now,
    };

    Storage::put_persistent(env, StorageKey::ResourcePolicy(resource_id), &resource);

    Ok(())
}

/// Get access policy for a resource
pub fn get_access_policy(env: &Env, resource_id: String) -> Result<AccessPolicy, Error> {
    Storage::get_persistent::<ResourceAccess>(env, &StorageKey::ResourcePolicy(resource_id))
        .ok_or(Error::ResourceNotFound)
        .map(|r| r.policy)
}

/// Check if a member can access a resource
pub fn can_access_resource(
    env: &Env,
    member: Address,
    resource_id: String,
) -> Result<bool, Error> {
    let policy = get_access_policy(env, resource_id)?;

    match policy {
        AccessPolicy::Public => Ok(true),
        
        AccessPolicy::Authenticated => {
            // Check if member has any role
            match permissions::get_member_roles(env, member) {
                Ok(_) => Ok(true),
                Err(_) => Ok(false),
            }
        }
        
        AccessPolicy::RoleBased(ref roles) => {
            for role in roles.iter() {
                if permissions::has_role(env, member.clone(), role).unwrap_or(false) {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        
        AccessPolicy::PermissionBased(ref permissions_list) => {
            for perm in permissions_list.iter() {
                if permissions::has_permission(env, member.clone(), perm.clone()).unwrap_or(false) {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        
        AccessPolicy::Whitelist(ref addresses) => {
            for addr in addresses.iter() {
                if addr == &member {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        
        AccessPolicy::Custom(_) => {
            // Custom policies can be implemented as needed
            Ok(false)
        }
    }
}

/// Validate that a member has permission before executing an operation
pub fn require_permission(
    env: &Env,
    member: Address,
    permission: crate::types::Permission,
) -> Result<(), Error> {
    if permissions::has_permission(env, member, permission)? {
        Ok(())
    } else {
        Err(Error::PermissionDenied)
    }
}

/// Validate that a member has a role before executing an operation
pub fn require_role(
    env: &Env,
    member: Address,
    role_name: String,
) -> Result<(), Error> {
    if permissions::has_role(env, member, role_name)? {
        Ok(())
    } else {
        Err(Error::PermissionDenied)
    }
}

/// Validate that a member has access to a resource
pub fn require_resource_access(
    env: &Env,
    member: Address,
    resource_id: String,
) -> Result<(), Error> {
    if can_access_resource(env, member, resource_id)? {
        Ok(())
    } else {
        Err(Error::AccessDenied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_public_access() {
        let env = soroban_sdk::Env::default();
        let admin = soroban_sdk::Address::generate(&env);
        let member = soroban_sdk::Address::generate(&env);

        // Initialize contract
        admin::initialize(&env, admin.clone()).unwrap();

        // Set public access policy
        let resource_id = String::from_str(&env, "test_resource");
        set_access_policy(
            &env,
            admin,
            resource_id.clone(),
            AccessPolicy::Public,
        ).unwrap();

        // Anyone should be able to access
        assert!(can_access_resource(&env, member, resource_id).unwrap());
    }
}
