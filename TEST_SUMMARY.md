# Database Integration Tests Summary

## Overview

Comprehensive integration tests have been created for the identity service database layer. These tests exercise the PostgreSQL database operations through the generated sqlc query interfaces.

## Files Created

### Test Files (`auth/postgres/db/`)

1. **user_test.go** - User session and token management tests
   - Session listing
   - Token revocation (access and refresh tokens)

2. **role_test.go** - Role-based access control (RBAC) tests
   - Role creation and lookup
   - Permission creation and management
   - Role-to-user assignment
   - Permission-to-role assignment
   - User permission resolution through role hierarchy

3. **token_test.go** - Token lifecycle tests
   - Access token management (save, check active status, revoke)
   - Refresh token management (save, lookup, rotation)
   - One-time token (OTT) management (email verification, password reset)
   - Backup code management (insert, lookup, mark used, delete)

4. **credential_test.go** - WebAuthn credential tests
   - Credential storage (public key, attestation, transports)
   - User credential lookup
   - Credential deletion
   - Sign count updates (anti-cloning protection)

### Test Utilities

**internal/testhelper/db.go** - Database connection and setup utilities
- `GetDBConfig()` - Load database configuration from environment
- `ConnectDB()` - Create a connection pool with automatic cleanup
- `TruncateTables()` - Truncate tables between tests for isolation
- `GetConnection()` - Get a single connection from the pool

### Documentation

**auth/postgres/db/README_TESTS.md** - Complete testing guide
- Setup instructions
- Running tests
- Test file descriptions
- Environment variables
- Database schema overview
- Troubleshooting

## Test Coverage

### Total Tests: 27

**User Tests (3)**
- ListSessionsByUser
- RevokeAllAccessTokensForUser  
- RevokeAllRefreshTokensForUser

**Role Tests (9)**
- CreateRole
- GetRoleByCode
- GetRoleByID
- CreatePermission
- GetPermissionByCode
- ListPermissions
- AssignRoleToUser
- SetRolePermission
- GetPermissionsForUser

**Token Tests (10)**
- SaveAccessToken
- IsAccessTokenActive
- SaveRefreshToken
- FindRefreshTokenByHash
- SaveOTT
- FindOTTByHash
- InsertBackupCode
- FindBackupCodeByHash
- MarkBackupCodeUsed
- DeleteBackupCodesForUser
- RevokeAccessToken

**Credential Tests (5)**
- SaveCredential
- FindCredentialsByUserID
- DeleteCredential
- UpdateCredentialSignCount

## Running the Tests

### Prerequisites
```bash
# Start test database
task test:db:up

# Run migrations
task test:migrate:up
```

### Execute All Tests
```bash
go test ./auth/postgres/db/... -v
```

### Run Specific Test
```bash
go test ./auth/postgres/db/ -run TestCreateRole -v
```

### With Coverage Report
```bash
go test ./auth/postgres/db/ -coverprofile=coverage.out
go tool cover -html=coverage.out
```

## Architecture

### Test Isolation
Each test:
1. Establishes a connection to the test database
2. Truncates relevant tables (CASCADE to handle foreign keys)
3. Executes the test operation
4. Automatically closes the connection via cleanup function

### Database Operations
Tests use the generated sqlc queries which provide:
- Type-safe database access
- SQL injection prevention
- Efficient query execution
- Proper parameter binding

### Helper Functions
Common patterns are extracted into helpers:
- `insertTestUser()` - Creates test users directly (used across all test files)
- `setupTestDB()` / `setupRoleTestDB()` / etc. - Per-file database setup

## Environment Configuration

### Default Values
```
DB_HOST=localhost
DB_PORT=5433
DB_USER=testuser
DB_PASSWORD=testpass
DB_NAME=identity_test
```

Override via environment variables or `.env.test` file.

## Database Tables Tested

- `users` - User accounts with login/profile data
- `roles` - RBAC role definitions
- `permissions` - RBAC permission codes
- `user_roles` - User-to-role assignments
- `role_permissions` - Role-to-permission assignments
- `access_tokens` - Short-lived API tokens
- `refresh_tokens` - Long-lived session tokens
- `one_time_tokens` - Email verification & password reset tokens
- `backup_codes` - Recovery codes for 2FA
- `webauthn_credentials` - WebAuthn authenticator data

## Key Design Decisions

### No User CRUD Tests
The generated code doesn't expose `CreateUser`, `UpdateUser`, etc. These are higher-level concerns managed by the auth domain layer. Tests instead focus on the lower-level operations sqlc exposes.

### Direct SQL for User Setup
Tests use raw SQL to insert test users, bypassing the query layer. This keeps tests focused on the specific operations being tested.

### Cascade Truncation
Tests use `TRUNCATE CASCADE` to clean up tables in dependency order, avoiding manual coordination of cleanup.

### No Transaction Rollback
Tests clean up via truncation instead of transaction rollback. This simulates realistic integration testing where each test represents an independent scenario.

## Next Steps

To extend the tests:

1. **Add Integration Tests** - Test multi-step flows (user registration → email verification → login)
2. **Add Performance Tests** - Benchmark token lookups, permission checks
3. **Add Concurrency Tests** - Verify no race conditions in concurrent access
4. **Add Migration Tests** - Verify migrations work forward and backward
5. **Add Error Handling Tests** - Test constraint violations, invalid data

## Notes

- All tests are isolated and can run in any order
- Default parallel execution is disabled; use `-parallel N` to run concurrently
- Tests run against real PostgreSQL, not mocks, ensuring true integration testing
- The test database must be healthy and have migrations applied before tests run
