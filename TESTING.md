# Testing Migrations

This directory includes Docker Compose and Taskfile tools for testing migrations locally before deploying.

## Prerequisites

- Docker and Docker Compose installed
- `task` CLI installed (from [Task](https://taskfile.dev))
- `goose` CLI installed (for running migrations):
  ```bash
  go install github.com/pressly/goose/v3/cmd/goose@latest
  ```

## Quick Start

### 1. Start the test database
```bash
task test:db:up
```

This starts a PostgreSQL 17 container on `localhost:5433` with:
- User: `testuser`
- Password: `testpass`
- Database: `identity_test`

### 2. Run migrations
```bash
task test:migrate:up
```

This runs all migrations in the `migrations/` directory against the test database.

### 3. Verify migrations worked
```bash
task test:db:query
```

This queries the users table structure to verify the schema.

### 4. Test rollback (optional)
```bash
task test:migrate:down
```

This rolls back all migrations to verify the DOWN migrations work correctly.

## Available Commands

```bash
task test:db:up           # Start PostgreSQL test container
task test:db:down         # Stop PostgreSQL test container
task test:db:logs         # Stream PostgreSQL logs
task test:db:tables       # List all tables in test database
task test:db:query        # Query users table structure
task test:db:clean        # Stop container and remove volumes
task test:migrate:up      # Run all migrations up
task test:migrate:down    # Rollback all migrations
task test:migrate:status  # Show migration status
```

## Custom Environment

To use different database credentials, edit the `vars` section in `Taskfile.yml`:

```yaml
vars:
  DB_USER: myuser
  DB_PASSWORD: mypass
  DB_NAME: identity_test
  DB_PORT: '5433'
```

Then run tasks normally:
```bash
task test:db:up
```

## Workflow Example

Testing the fixed migration (003_add_enums.sql):

```bash
# 1. Start fresh database
task test:db:clean
task test:db:up

# 2. Run migrations
task test:migrate:up

# 3. Verify tables were created
task test:db:query

# 4. Test rollback
task test:migrate:down

# 5. Run forward again to confirm
task test:migrate:up

# 6. Check migration status
task test:migrate:status

# 7. Cleanup
task test:db:clean
```

## Troubleshooting

### "goose not installed"
```bash
go install github.com/pressly/goose/v3/cmd/goose@latest
```

### Database connection refused
Ensure the database is running and healthy:
```bash
docker compose ps
```

### Migration fails
Check the logs:
```bash
task test:db:logs
```

Or query the schema version:
```bash
docker compose exec -T postgres psql -U testuser -d identity_test -c "SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 5;"
```

### Clean up stuck containers
```bash
task test:db:clean
```

## Direct Docker Commands

If you prefer not using Taskfile:

```bash
# Start database
docker compose up -d postgres

# Run migrations with goose
goose postgres "user=testuser password=testpass host=localhost port=5433 dbname=identity_test sslmode=disable" -dir ./migrations up

# Connect to database
docker compose exec postgres psql -U testuser -d identity_test

# View migration status
goose postgres "user=testuser password=testpass host=localhost port=5433 dbname=identity_test sslmode=disable" -dir ./migrations status

# Rollback migrations
goose postgres "user=testuser password=testpass host=localhost port=5433 dbname=identity_test sslmode=disable" -dir ./migrations down-to 0

# Stop database
docker compose down -v
```
