# Database Integration Tests

This directory contains integration tests for the PostgreSQL database layer using the generated sqlc queries.

## Setup

Before running tests, you need to have the test database running and migrated:

```bash
# Start the test database
task test:db:up

# Run migrations
task test:migrate:up
```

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

### testhelper/db.go
Provides utilities for tests:
- `GetDBConfig()` - Load database config from environment
- `ConnectDB()` - Connect to test database
- `TruncateTables()` - Clean up tables between tests
- `GetConnection()` - Get a single connection from pool

## Environment Variables

Tests use these environment variables (defaults shown):
- `DB_HOST=localhost`
- `DB_PORT=5433`
- `DB_USER=testuser`
- `DB_PASSWORD=testpass`
- `DB_NAME=identity_test`

You can override these by setting them in your environment or in a `.env.test` file.

## Test Database Cleanup

Each test function calls `setupTestDB()` or similar which:
1. Connects to the database
2. Truncates all relevant tables
3. Registers a cleanup function to close the connection

This ensures tests are isolated and don't interfere with each other.

## Notes

- Tests run against the actual PostgreSQL database, not mocks
- Each test runs in a transaction context where applicable
- Table truncation uses CASCADE to handle foreign keys
- Tests are sequential by default; use `-parallel N` for concurrent runs
- The test database must be healthy before running tests

## Troubleshooting

### "Database connection refused"
Ensure the test database is running:
```bash
task test:db:up
docker compose ps
```

### "Migration table not found"
Run migrations first:
```bash
task test:migrate:up
```

### Tests pass individually but fail together
This usually indicates test isolation issues. Check that:
- Table truncation is working properly
- No lingering transactions are holding locks
- The database is not in a transaction that was rolled back

### Clear the test database
```bash
docker compose down -v
task test:db:up
task test:migrate:up
```
