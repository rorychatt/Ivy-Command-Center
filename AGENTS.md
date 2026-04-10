# Ivy Command Center — Agent Instructions

Ivy Command Center is a permission management TUI app built with the [Ivy Framework](https://docs.ivy.app).

For Ivy Framework UI conventions, widgets, hooks, and patterns, see the Ivy Framework's `AGENTS.md`.

## Project Structure

```
Ivy-Command-Center/
├── AGENTS.md                           # This file
├── README.md
└── IvyCommandCenter/                   # Ivy Framework TUI app
    ├── Program.cs                      # Entry point — configures DI and starts the Ivy server
    ├── IvyCommandCenter.csproj         # Project file
    ├── Apps/                           # App views (each is a top-level [App] page)
    │   ├── DashboardApp.cs             # Main dashboard
    │   ├── KeyVaultApp.cs              # Master key management
    │   ├── ScopedKeysApp.cs            # Scoped key management
    │   └── ResourceCatalogApp.cs       # Resource catalog browser
    ├── Models/                         # Domain models
    │   ├── Permission.cs               # Permission model
    │   ├── Resource.cs                 # Resource model
    │   ├── MasterKey.cs                # Master key model
    │   └── ScopedKey.cs                # Scoped key model
    └── Services/                       # Business logic services (registered as singletons in DI)
        ├── KeyVaultService.cs          # Master key CRUD and storage
        ├── ScopedKeyService.cs         # Scoped key CRUD and storage
        └── PermissionService.cs        # Permission evaluation and management
```

## Architecture

- **Permission model:** Resource-action-scope. Permissions are defined as a triple of (resource, action, scope) and evaluated by `PermissionService`.
- **Dependency injection:** Interface-based DI. Services are registered as singletons in `Program.cs` and consumed in views via `UseService<T>()`.
- **In-memory stores:** Services currently use in-memory data structures — there is no database or persistence layer.
- **App shell:** Uses `AppShellSettings` with tabs (`UseTabs(preventDuplicates: true)`).

## Conventions

- Follow the Ivy Framework patterns for all UI code: `ViewBase`, `UseState`, `UseQuery`, layouts with `|` operator, etc.
- Apps go in `Apps/`, models in `Models/`, services in `Services/`.
- Register new services in `Program.cs` before `server.AddAppsFromAssembly()`.
- Use `[App]` attribute with lowercase named parameters for new apps.
