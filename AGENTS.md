# Ivy Command Center

## Architecture

This is a .NET 8 solution with a resource-action-scope permission model.

### Core Library (`src/Ivy.CommandCenter/`)
- **Models/** — `Permission`, `Role`, `AccessPolicy`, `Resource`, `AccessRequest`, `AccessResult`
- **Services/** — `PermissionService`, `RoleService`, `PolicyStore`, `ResourceRegistry` (all in-memory, thread-safe via `ConcurrentDictionary`)
- **Authorization/** — `AccessGate` (entry point) and `PolicyEvaluator` (evaluates policies)

### Server (`src/Ivy.CommandCenter.Server/`)
- ASP.NET minimal API with endpoints in `Endpoints/`
- Services registered as singletons (in-memory store)

### Client SDK (`src/Ivy.CommandCenter.Client/`)
- `CommandCenterClient` — HTTP client wrapping the server API

### Tests (`tests/Ivy.CommandCenter.Tests/`)
- xUnit tests covering permission matching, policy evaluation, and the access gate pipeline

## Conventions
- All services use interface-based DI
- Permission matching is case-insensitive
- Wildcard scope `*` matches any scope
- In-memory stores are the default; persistence can be added by implementing the interfaces
