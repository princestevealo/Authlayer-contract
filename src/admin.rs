//! Admin functionality for StellarGuard

use crate::errors::Error;
use crate::storage::{Storage, StorageKey};
use soroban_sdk::{Address, Env};

/// Initialize the contract with an admin
pub fn initialize(env: &Env, admin: Address) -> Result<(), Error> {
    // Check if already initialized
    if Storage::has_persistent(env, &StorageKey::Initialized) {
        return Err(Error::AlreadyInitialized);
    }

    // Require auth from admin
    admin.require_auth();

    // Set admin
    Storage::put_persistent(env, StorageKey::Admin, &admin);
    
    // Mark as initialized
    Storage::put_persistent(env, StorageKey::Initialized, &true);

    // Initialize stats
    Storage::put_persistent(
        env,
        StorageKey::Stats,
        &crate::types::ContractStats {
            total_roles: 0,
            total_members: 0,
            total_permissions: 0,
            total_resources: 0,
            total_audit_entries: 0,
        },
    );

    Ok(())
}

/// Get the current admin
pub fn get_admin(env: &Env) -> Result<Address, Error> {
    Storage::get_persistent::<Address>(env, &StorageKey::Admin)
        .ok_or(Error::NotInitialized)
}

/// Transfer admin rights to a new address
pub fn transfer_admin(
    env: &Env,
    current_admin: Address,
    new_admin: Address,
) -> Result<(), Error> {
    // Verify caller is admin
    current_admin.require_auth();

    let admin = get_admin(env)?;
    if admin != current_admin {
        return Err(Error::Unauthorized);
    }

    // Update admin
    Storage::put_persistent(env, StorageKey::Admin, &new_admin);

    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_initialize() {
        let env = soroban_sdk::Env::default();
        let admin = soroban_sdk::Address::generate(&env);

        // Initialize
        assert!(initialize(&env, admin.clone()).is_ok());

        // Should fail if already initialized
        assert_eq!(initialize(&env, admin), Err(Error::AlreadyInitialized));
    }

    #[test]
    fn test_get_admin() {
        let env = soroban_sdk::Env::default();
        let admin = soroban_sdk::Address::generate(&env);

        // Should fail if not initialized
        assert_eq!(get_admin(&env), Err(Error::NotInitialized));

        // Initialize
        initialize(&env, admin.clone()).unwrap();

        // Should return admin
        assert_eq!(get_admin(&env), Ok(admin));
    }

    #[test]
    fn test_transfer_admin() {
        let env = soroban_sdk::Env::default();
        let admin1 = soroban_sdk::Address::generate(&env);
        let admin2 = soroban_sdk::Address::generate(&env);

        initialize(&env, admin1.clone()).unwrap();

        // Transfer admin
        assert!(transfer_admin(&env, admin1.clone(), admin2.clone()).is_ok());

        // New admin should be the current admin
        assert_eq!(get_admin(&env), Ok(admin2));

        // Old admin should not be able to transfer anymore
        let admin3 = soroban_sdk::Address::generate(&env);
        assert_eq!(
            transfer_admin(&env, admin1.clone(), admin3),
            Err(Error::Unauthorized)
        );
    }
}
