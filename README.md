# Ivy Command Center

Permission-based access control for Ivy apps.

## Projects

- **Ivy.CommandCenter** — Core library with permission models, services, and authorization logic
- **Ivy.CommandCenter.Server** — ASP.NET minimal API host
- **Ivy.CommandCenter.Client** — Client SDK for other Ivy services
- **Ivy.CommandCenter.Tests** — Unit tests

## Quick Start

```bash
# Build
dotnet build

# Run tests
dotnet test

# Run server
cd src/Ivy.CommandCenter.Server
dotnet run
```

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/permissions/{userId}` | List user's permissions |
| POST | `/api/access/check` | Check if a user can perform an action |
| GET | `/api/roles` | List all roles |
| POST | `/api/roles` | Create a role |
| DELETE | `/api/roles/{name}` | Delete a role |
| PUT | `/api/policies` | Assign roles to a user |
| DELETE | `/api/policies/{userId}` | Remove a user's policy |

## Permission Model

Permissions are structured as `Resource:Action:Scope`:
- **Resources**: `Database`, `Project`, `App`
- **Actions**: `Read`, `Write`, `Execute`, `Develop`, `Admin`
- **Scope**: Resource-specific qualifier (e.g., database name, project name) or `*` for all
