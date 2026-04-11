# Ivy Command Center

A centralized tool for managing fine-grained API access control. Register wildcard API keys, define resources, and create scoped sharable keys with specific permissions.

## Features

- **Key Vault** — Register and manage master/wildcard API keys for databases, APIs, and services
- **Resource Catalog** — Define what resources each key covers (tables, endpoints, actions)
- **Scoped Keys** — Generate derivative tokens with restricted access to specific resources
- **Dashboard** — Overview of all registered keys, active scoped keys, and recent activity

## Quick Start

```bash
cd IvyCommandCenter
dotnet run
```

## Authentication

Authentication uses vault-stored users with Argon2 password hashing and JWT tokens.

### Required User Secrets

```bash
dotnet user-secrets set "BasicAuth:HashSecret" "<base64-encoded-secret>"
dotnet user-secrets set "BasicAuth:JwtSecret" "<base64-encoded-secret>"
```

| Secret | Purpose |
|--------|---------|
| `BasicAuth:HashSecret` | Argon2 password hashing secret |
| `BasicAuth:JwtSecret` | JWT token signing secret |

> **Note:** `BasicAuth:Users` is no longer used. Login validates against vault-stored users managed through the Command Center UI. If you have this secret configured, it can be safely removed.

### Generating Secrets

Generate a random 32-byte base64-encoded secret:

```bash
# macOS / Linux
openssl rand -base64 32

# PowerShell (Windows / cross-platform)
[Convert]::ToBase64String((1..32 | ForEach-Object { Get-Random -Max 256 }) -as [byte[]])
```

Then set both secrets:

```bash
dotnet user-secrets set "BasicAuth:HashSecret" "$(openssl rand -base64 32)"
dotnet user-secrets set "BasicAuth:JwtSecret" "$(openssl rand -base64 32)"
```

### Rotating Secrets

| Secret | Impact of rotation | Recovery |
|---|---|---|
| `BasicAuth:JwtSecret` | All active sessions invalidated — users must re-login. Access tokens expire within 15 min, refresh tokens within 24 hr. | Update the secret and restart the server. No data loss. |
| `BasicAuth:HashSecret` | **Destructive** — all stored password hashes become invalid. No user can log in. | Update the secret, restart, then reset every user's password. Treat as immutable after initial setup; only rotate if compromised. |

### Default Admin

On first run, a default admin user is seeded. Change the default password after initial setup.

## Configuration

| Key | Default | Description |
|-----|---------|-------------|
| `ScopedKeyService:CacheTtlSeconds` | `30` | TTL in seconds for the in-memory user-active and scoped-key caches in `ScopedKeyService`. Lower values reduce stale-data risk; higher values reduce repeated lookups. |
| `BasicAuth:HashSecret` | _(none)_ | Base64-encoded Argon2 secret used as pepper for password hashing. **Required.** See [Authentication](#authentication) for setup and rotation. |
| `BasicAuth:JwtSecret` | _(none)_ | Base64-encoded secret for signing JWT tokens. **Required.** See [Authentication](#authentication) for setup and rotation. |

Set via environment variables, user secrets, or an `appsettings.json` file:

```bash
# Via user secrets
dotnet user-secrets set "ScopedKeyService:CacheTtlSeconds" "60"
```

```json
// Via appsettings.json (create in IvyCommandCenter/ project root if needed)
{
  "ScopedKeyService": {
    "CacheTtlSeconds": 60
  }
}
```

## Storage

Data is stored in `~/.ivy-command-center/vault.json`.
