using System.ComponentModel.DataAnnotations;
using Ivy;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;

namespace IvyCommandCenter.Apps;

public class RoleForm
{
    [Required]
    public string Name { get; set; } = "";

    public string Description { get; set; } = "";
}

[App(icon: Icons.ShieldCheck, description: "Define and manage roles with resource permissions", order: 4)]
public class RolesApp : ViewBase
{
    public override object? Build()
    {
        var vault = UseService<IKeyVaultService>();
        var client = UseService<IClientProvider>();
        var refreshToken = UseRefreshToken();

        var showCreate = UseState(false);
        var editingRoleId = UseState<string?>(null);

        var roles = vault.GetRoles();

        return Layout.Vertical(
            Layout.Horizontal(
                Text.H2("Roles"),
                new Button("Create Role", onClick: _ => showCreate.Set(true))
                    .Icon(Icons.Plus).Variant(ButtonVariant.Primary)
            ).AlignContent(Align.SpaceBetween).Width(Size.Full()),

            roles.Count == 0
                ? (object)new Card(
                    new Callout("No roles defined yet. Create a role to assign permissions.")
                        .Variant(CalloutVariant.Info)
                )
                : Layout.Vertical(
                    roles.Select(role =>
                    {
                        return (object)new Card(
                            Layout.Horizontal(
                                Layout.Vertical(
                                    Text.H3(role.Name),
                                    Text.Muted(role.Description ?? "No description"),
                                    Text.Muted($"{role.Permissions.Count} permission(s){(role.IsBuiltIn ? " | Built-in" : "")}")
                                ).Width(Size.Grow()),
                                Layout.Horizontal(
                                    new Button("Edit", onClick: _ => editingRoleId.Set(role.Id))
                                        .Icon(Icons.Pencil).Variant(ButtonVariant.Outline),
                                    role.IsBuiltIn
                                        ? null
                                        : new Button("Delete", onClick: _ =>
                                        {
                                            vault.DeleteRole(role.Id);
                                            client.Toast($"Role '{role.Name}' deleted.", "Roles");
                                            refreshToken.Refresh();
                                        }).Icon(Icons.Trash).Variant(ButtonVariant.Destructive)
                                            .WithConfirm($"Delete role '{role.Name}'? It will be removed from all users.",
                                                "Confirm Delete", confirmLabel: "Delete", destructive: true)
                                ).Gap(2)
                            ).AlignContent(Align.Center).Width(Size.Full())
                        );
                    })
                ).Gap(3),

            showCreate.Value
                ? new CreateRoleDialog(showCreate, vault, client, refreshToken)
                : null,

            editingRoleId.Value is not null
                ? new EditRoleDialog(editingRoleId, vault, client, refreshToken)
                : null
        ).Gap(4).Padding(6);
    }
}

public class CreateRoleDialog(
    IState<bool> isOpen,
    IKeyVaultService vault,
    IClientProvider client,
    RefreshToken refreshToken) : ViewBase
{
    public override object? Build()
    {
        var form = UseState(() => new RoleForm());
        var selectedResources = UseState<HashSet<string>>(() => []);
        var selectedActions = UseState(AllowedActions.Read);

        var resources = vault.GetResources();

        return Layout.Vertical(
            form.Value.ToForm(),

            resources.Count > 0
                ? Layout.Vertical(
                    Text.H3("Permissions"),
                    Layout.Vertical(
                        resources.Select(r =>
                        {
                            var isSelected = selectedResources.Value.Contains(r.Id);
                            return (object)new Button(
                                $"{(isSelected ? "[x]" : "[ ]")} {r.Name} ({r.Kind} - {r.Path})",
                                onClick: _ =>
                                {
                                    var newSet = new HashSet<string>(selectedResources.Value);
                                    if (isSelected) newSet.Remove(r.Id);
                                    else newSet.Add(r.Id);
                                    selectedResources.Set(newSet);
                                }
                            ).Variant(isSelected ? ButtonVariant.Secondary : ButtonVariant.Outline)
                                .Width(Size.Full());
                        })
                    ).Gap(1),
                    Text.H3("Allowed Actions"),
                    Layout.Horizontal(
                        Enum.GetValues<AllowedActions>()
                            .Where(a => a != AllowedActions.None && a != AllowedActions.All)
                            .Select(action =>
                            {
                                var isSelected = (selectedActions.Value & action) == action;
                                return (object)new Button(action.ToString(), onClick: _ =>
                                {
                                    selectedActions.Set(isSelected
                                        ? selectedActions.Value & ~action
                                        : selectedActions.Value | action);
                                }).Variant(isSelected ? ButtonVariant.Secondary : ButtonVariant.Outline);
                            })
                    ).Gap(1)
                )
                : null,

            new Button("Create Role", onClick: _ =>
            {
                if (string.IsNullOrWhiteSpace(form.Value.Name))
                {
                    client.Toast("Role name is required.", "Error");
                    return;
                }

                if (vault.GetRoleByName(form.Value.Name) is not null)
                {
                    client.Toast($"Role '{form.Value.Name}' already exists.", "Error");
                    return;
                }

                var permissions = selectedResources.Value
                    .Select(rid => new RolePermission { ResourceId = rid, Actions = selectedActions.Value })
                    .ToList();

                vault.AddRole(new Role
                {
                    Name = form.Value.Name,
                    Description = form.Value.Description,
                    Permissions = permissions
                });

                client.Toast($"Role '{form.Value.Name}' created.", "Roles");
                isOpen.Set(false);
                refreshToken.Refresh();
            }).Variant(ButtonVariant.Primary).Icon(Icons.Plus)
        ).Gap(4).ToDialog(isOpen, "Create Role");
    }
}

public class EditRoleDialog(
    IState<string?> editingRoleId,
    IKeyVaultService vault,
    IClientProvider client,
    RefreshToken refreshToken) : ViewBase
{
    public override object? Build()
    {
        var role = vault.GetRole(editingRoleId.Value!);
        if (role is null)
        {
            editingRoleId.Set(null);
            return null;
        }

        var form = UseState(() => new RoleForm { Name = role.Name, Description = role.Description ?? "" });
        var selectedResources = UseState(() => new HashSet<string>(role.Permissions.Select(p => p.ResourceId)));
        var selectedActions = UseState(() => role.Permissions.FirstOrDefault()?.Actions ?? AllowedActions.Read);
        var isOpen = UseState(true);

        var resources = vault.GetResources();

        return Layout.Vertical(
            form.Value.ToForm(),

            resources.Count > 0
                ? Layout.Vertical(
                    Text.H3("Permissions"),
                    Layout.Vertical(
                        resources.Select(r =>
                        {
                            var isSelected = selectedResources.Value.Contains(r.Id);
                            return (object)new Button(
                                $"{(isSelected ? "[x]" : "[ ]")} {r.Name} ({r.Kind} - {r.Path})",
                                onClick: _ =>
                                {
                                    var newSet = new HashSet<string>(selectedResources.Value);
                                    if (isSelected) newSet.Remove(r.Id);
                                    else newSet.Add(r.Id);
                                    selectedResources.Set(newSet);
                                }
                            ).Variant(isSelected ? ButtonVariant.Secondary : ButtonVariant.Outline)
                                .Width(Size.Full());
                        })
                    ).Gap(1),
                    Text.H3("Allowed Actions"),
                    Layout.Horizontal(
                        Enum.GetValues<AllowedActions>()
                            .Where(a => a != AllowedActions.None && a != AllowedActions.All)
                            .Select(action =>
                            {
                                var isSelected = (selectedActions.Value & action) == action;
                                return (object)new Button(action.ToString(), onClick: _ =>
                                {
                                    selectedActions.Set(isSelected
                                        ? selectedActions.Value & ~action
                                        : selectedActions.Value | action);
                                }).Variant(isSelected ? ButtonVariant.Secondary : ButtonVariant.Outline);
                            })
                    ).Gap(1)
                )
                : null,

            new Button("Save Changes", onClick: _ =>
            {
                if (string.IsNullOrWhiteSpace(form.Value.Name))
                {
                    client.Toast("Role name is required.", "Error");
                    return;
                }

                role.Name = form.Value.Name;
                role.Description = form.Value.Description;
                role.Permissions = selectedResources.Value
                    .Select(rid => new RolePermission { ResourceId = rid, Actions = selectedActions.Value })
                    .ToList();

                vault.UpdateRole(role);
                client.Toast($"Role '{role.Name}' updated.", "Roles");
                editingRoleId.Set(null);
                refreshToken.Refresh();
            }).Variant(ButtonVariant.Primary).Icon(Icons.Check)
        ).Gap(4).ToDialog(isOpen, "Edit Role");
    }
}
