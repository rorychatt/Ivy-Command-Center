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

## Storage

Data is stored in `~/.ivy-command-center/vault.json`.
