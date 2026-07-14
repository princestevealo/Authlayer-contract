//! Event emission for StellarGuard contract

use crate::types::{AuditAction, Permission};
use soroban_sdk::{symbol_short, Address, Env, String};

pub struct Events;

impl Events {
    // Role events
    pub fn role_created(env: &Env, role_name: String, admin: Address) {
        env.events()
            .publish((symbol_short!("role_crt"),), (&role_name, &admin));
    }

    pub fn role_updated(env: &Env, role_name: String, admin: Address) {
        env.events()
            .publish((symbol_short!("role_upd"),), (&role_name, &admin));
    }

    pub fn role_deleted(env: &Env, role_name: String, admin: Address) {
        env.events()
            .publish((symbol_short!("role_del"),), (&role_name, &admin));
    }

    // Permission events
    pub fn role_granted(
        env: &Env,
        member: Address,
        role_name: String,
        admin: Address,
    ) {
        env.events()
            .publish((symbol_short!("role_grt"),), (&member, &role_name, &admin));
    }

    pub fn role_revoked(
        env: &Env,
        member: Address,
        role_name: String,
        admin: Address,
    ) {
        env.events()
            .publish((symbol_short!("role_rev"),), (&member, &role_name, &admin));
    }

    pub fn permission_granted(
        env: &Env,
        member: Address,
        permission: String,
        admin: Address,
    ) {
        env.events()
            .publish((symbol_short!("perm_grt"),), (&member, &permission, &admin));
    }

    pub fn permission_revoked(
        env: &Env,
        member: Address,
        permission: String,
        admin: Address,
    ) {
        env.events()
            .publish((symbol_short!("perm_rev"),), (&member, &permission, &admin));
    }

    // Delegation events
    pub fn delegation_granted(
        env: &Env,
        delegator: Address,
        role_name: String,
        admin: Address,
    ) {
        env.events()
            .publish((symbol_short!("del_grt"),), (&delegator, &role_name, &admin));
    }

    pub fn delegation_executed(
        env: &Env,
        delegator: Address,
        delegate: Address,
        role_name: String,
    ) {
        env.events()
            .publish((symbol_short!("del_exe"),), (&delegator, &delegate, &role_name));
    }

    // Access control events
    pub fn access_policy_updated(env: &Env, resource_id: String, admin: Address) {
        env.events()
            .publish((symbol_short!("access_upd"),), (&resource_id, &admin));
    }

    pub fn admin_transferred(env: &Env, old_admin: Address, new_admin: Address) {
        env.events()
            .publish((symbol_short!("admin_xfr"),), (&old_admin, &new_admin));
    }

    // Error events
    pub fn access_denied(env: &Env, member: Address, resource_id: String) {
        env.events()
            .publish((symbol_short!("access_dn"),), (&member, &resource_id));
    }
}
