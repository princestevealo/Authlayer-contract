# StellarGuard Contract Module - Quick Reference

## Overview
The contract folder contains the Soroban smart contract implementation for StellarGuard, a role-based access control system built in Rust for the Stellar blockchain.

## Directory Structure
```
contract/
├── src/
│   ├── lib.rs              # Main contract entry point
│   ├── types.rs            # Permission and role types
│   ├── admin.rs            # Admin initialization and management
│   ├── roles.rs            # Role creation and management
│   ├── permissions.rs      # Permission assignment and checking
│   ├── validation.rs       # Access control validation
│   ├── storage.rs          # Storage abstraction
│   ├── events.rs           # Event emission
│   ├── errors.rs           # Error types
│   └── test.rs             # Unit tests
├── tests/                  # Integration tests
├── benches/                # Performance benchmarks
├── docs/                   # Contract documentation
├── Cargo.toml              # Dependencies and metadata
└── rust-toolchain.toml     # Rust version lock
```

## Key Files Explained

| File | Purpose |
|------|---------|
| `src/lib.rs` | Main contract with all public methods |
| `src/types.rs` | Permission, Role, and AccessPolicy definitions |
| `src/admin.rs` | Admin initialization and transfer logic |
| `src/roles.rs` | Role creation, deletion, and inheritance |
| `src/permissions.rs` | Permission/role assignment and verification |
| `src/validation.rs` | Access control policy enforcement |
| `src/storage.rs` | Storage key management and TTL handling |
| `src/events.rs` | Event emission for state changes |
| `src/errors.rs` | Comprehensive error types |

## Common Commands

```bash
# Build the contract
cd contract
cargo build --release

# Run all tests
cargo test

# Run specific test
cargo test test_initialization

# Benchmark performance
cargo bench

# Check code for issues
cargo clippy

# Format code
cargo fmt

# Security audit
cargo audit
```

## Core Contract Methods

### Role Management
- `create_role()` - Create new role with permissions
- `get_role()` - Retrieve role details
- `list_roles()` - List all roles (paginated)
- `update_role_permissions()` - Update role's permissions
- `delete_role()` - Delete inactive role
- `set_role_inheritance()` - Create role hierarchy

### Permission Management
- `grant_role()` - Assign role to member
- `revoke_role()` - Remove role from member
- `has_role()` - Check member's role
- `grant_permission()` - Grant direct permission
- `revoke_permission()` - Revoke direct permission
- `has_permission()` - Check member's permission
- `has_any_permission()` - Check any of multiple permissions
- `has_all_permissions()` - Check all permissions

### Access Control
- `set_access_policy()` - Define resource policy
- `get_access_policy()` - Retrieve resource policy
- `can_access_resource()` - Check resource access

### Delegation & Time-Based
- `grant_delegation_rights()` - Allow role delegation
- `delegate_role()` - Member delegates role
- `grant_role_with_expiry()` - Grant time-limited role
- `is_role_expired()` - Check role expiration

### Batch Operations
- `grant_roles_batch()` - Grant multiple roles to member
- `revoke_roles_batch()` - Revoke multiple roles
- `grant_role_to_members()` - Grant role to multiple members

## Development Workflow

1. **Understand requirements** - Review contract design
2. **Make changes** to contract code in `src/`
3. **Write tests** in `src/test.rs` or `tests/`
4. **Run tests** with `cargo test`
5. **Performance check** with `cargo bench`
6. **Format & lint** with `cargo fmt` and `cargo clippy`
7. **Commit & push** changes

## Permission Types

```rust
pub enum Permission {
    Read,                // Read access
    Write,               // Write/modify access
    Delete,              // Delete access
    Execute,             // Execute functions
    ManageMembers,       // Manage members
    ManageRoles,         // Create/update roles
    ManagePermissions,   // Grant/revoke permissions
    Approve,             // Approval authority
    Custom(String),      // Custom permission
}
```

## Access Policy Types

```rust
pub enum AccessPolicy {
    Public,                          // Anyone can access
    Authenticated,                   // Need any role
    RoleBased(Vec<String>),          // Need specific roles
    PermissionBased(Vec<Permission>),// Need permissions
    Whitelist(Vec<Address>),         // Explicit whitelist
    Custom(String),                  // Custom logic
}
```

## Security Considerations

- **Admin Keys** - Protect carefully; controls all access
- **Least Privilege** - Design roles with minimal permissions
- **Audit Logs** - Monitor contract events
- **Role Limits** - Reasonable limits on members/roles
- **Expiration** - Use time-based roles for sensitive access

## Storage Estimates

| Operation | Size |
|-----------|------|
| Create role | 1-2 KB |
| Assign role | 500-800 B |
| Grant permission | 400-600 B |
| Set policy | 600 B - 1 KB |

## Testing

```bash
# Run all tests with verbose output
cargo test -- --nocapture

# Run tests for specific module
cargo test admin::

# Run single test
cargo test test_initialization -- --exact

# Run benchmarks
cargo bench --bench performance
```

## Resources

- **Main README** - [StellarGuard Overview](../README.md)
- **Architecture** - See docs/
- **Security** - See SECURITY.md
- **Contributing** - See CONTRIBUTING.md

## Next Steps

1. Understand the role and permission system
2. Review example usage in tests
3. Deploy to testnet for integration testing
4. Integrate with your Stellar application
