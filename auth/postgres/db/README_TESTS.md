# Database Integration Tests

This directory contains integration tests for the PostgreSQL database layer using the generated sqlc queries.

## Setup

No setup required. `TestMain` (see `main_test.go`) starts an ephemeral
Postgres container via [testcontainers-go](https://github.com/testcontainers/testcontainers-go)
and applies identity's migrations against it before any test runs — you only
need a working Docker daemon.

## Running Tests

### Run all database tests
```bash
go test ./auth/postgres/db/...
```

### Run specific test file
```bash
go test ./auth/postgres/db/ -run TestCreateUser
```

### Run with verbose output
```bash
go test ./auth/postgres/db/ -v
```

### Run with coverage
```bash
go test ./auth/postgres/db/ -cover
```

### Generate coverage report
```bash
go test ./auth/postgres/db/ -coverprofile=coverage.out
go tool cover -html=coverage.out
```

## Test Files

### user_test.go
Tests for user-related operations:
- `TestCreateUser` - User creation
- `TestGetUserByEmail` - Lookup user by email
- `TestGetUserByID` - Lookup user by ID
- `TestUpdateUser` - User information updates
- `TestUpdateUserPasswordHash` - Password hash updates
- `TestSoftDeleteUser` - Soft delete (logical deletion)
- `TestDuplicateEmailFails` - Email uniqueness constraint

### role_test.go
Tests for role and permission management:
- `TestCreateRole` - Role creation
- `TestGetRoleByCode` - Lookup role by code
- `TestGetRoleByID` - Lookup role by ID
- `TestCreatePermission` - Permission creation
- `TestGetPermissionByCode` - Lookup permission by code
- `TestListPermissions` - List all permissions
- `TestAssignRoleToUser` - Assign role to user
- `TestAssignPermissionToRole` - Assign permission to role
- `TestGetPermissionsForUser` - Get all permissions via user's roles

### token_test.go
Tests for token operations:
- `TestCreateAccessToken` - Access token creation
- `TestIsActiveAccessToken` - Check if access token is active
- `TestCreateRefreshToken` - Refresh token creation
- `TestFindRefreshTokenByHash` - Lookup refresh token
- `TestCreateOTT` - One-time token creation
- `TestFindOTTByHash` - Lookup one-time token
- `TestInsertBackupCode` - Backup code creation
- `TestFindBackupCodeByHash` - Lookup backup code
- `TestDeleteBackupCodesForUser` - Delete all backup codes for user
- `TestRevokeAccessToken` - Revoke access token

### credential_test.go
Tests for credential management (WebAuthn, FIDO2, etc.):
- `TestCreateCredential` - Credential creation
- `TestFindCredentialsByUserID` - Lookup credentials by user
- `TestDeleteCredential` - Credential deletion
- `TestMultipleCredentialTypes` - Multiple credential types per user

## Test Helpers

### main_test.go
`TestMain` starts one Postgres container for the whole package run
(`testhelper.StartPostgres`), applies migrations, and stores the pool in the
package-level `testPool` variable. The container is terminated once all
tests finish.

### testhelper/db.go
Provides utilities for tests:
- `StartPostgres()` - Launch an ephemeral Postgres container, apply migrations, return a pool and teardown func
- `BeginTx()` - Start a transaction on the shared pool, rolled back in `t.Cleanup`
- `GetConnection()` - Get a single connection from the pool

## Test Isolation

Each test function calls `setupTestDB()` or similar which:
1. Begins a transaction against the shared container's pool
2. Registers a rollback in `t.Cleanup`

Because nothing is ever committed, `t.Parallel()` tests never see each
other's fixtures even though they share one database.

## Notes

- Tests run against a real PostgreSQL instance (in a container), not mocks
- Each test runs in its own transaction, rolled back afterward
- Tests are sequential by default; use `-parallel N` for concurrent runs
- A working Docker daemon is required to run these tests

## Troubleshooting

### "Could not start container" / Docker errors
Ensure Docker is running and accessible to the current user; testcontainers-go
needs a working Docker (or Podman/Colima, etc.) daemon to launch the Postgres
container.

### Tests pass individually but fail together
This usually indicates test isolation issues. Check that:
- `setupXTestDB` is being called (so the test runs inside a rolled-back tx)
- No lingering transactions are holding locks
