#![cfg(test)]

use crate::*;
use soroban_sdk::Env;

#[test]
fn test_initialization() {
    let env = Env::default();
    let admin = soroban_sdk::Address::generate(&env);

    let contract = StellarGuard;
    
    // Initialize should succeed
    assert!(contract.initialize(env.clone(), admin.clone()).is_ok());

    // Get admin should return the admin
    match contract.get_admin(env) {
        Ok(retrieved_admin) => assert_eq!(retrieved_admin, admin),
        Err(_) => panic!("Failed to get admin"),
    }
}
