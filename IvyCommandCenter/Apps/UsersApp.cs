using System.ComponentModel.DataAnnotations;
using Ivy;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;
using Microsoft.Extensions.Options;

namespace IvyCommandCenter.Apps;

public class UserForm
{
    [Required]
    public string Username { get; set; } = "";

    public string DisplayName { get; set; } = "";

    public string Email { get; set; } = "";
}

[App(icon: Icons.Users, description: "Create and manage users with role assignments", order: 5)]
public class UsersApp : ViewBase
{
    public override object? Build()
    {
        var vault = UseService<IKeyVaultService>();
        var userService = UseService<IUserService>();
        var client = UseService<IClientProvider>();
        var refreshToken = UseRefreshToken();

        var showCreate = UseState(false);
        var editingUserId = UseState<string?>(null);
        var changingPasswordUserId = UseState<string?>(null);
        var expandedUserId = UseState<string?>(null);

        var users = vault.GetUsers();

        return Layout.Vertical(
            Layout.Horizontal(
                Text.H2("Users"),
                new Button("Create User", onClick: _ => showCreate.Set(true))
                    .Icon(Icons.Plus).Variant(ButtonVariant.Primary)
            ).AlignContent(Align.SpaceBetween).Width(Size.Full()),

            users.Count == 0
                ? (object)new Card(
                    new Callout("No users defined yet. Create a user to get started.")
                        .Variant(CalloutVariant.Info)
                )
                : Layout.Vertical(
                    users.Select(user =>
                    {
                        var isExpanded = expandedUserId.Value == user.Id;
                        return (object)new Card(
                            Layout.Vertical(
                                Layout.Horizontal(
                                    Layout.Vertical(
                                        Text.H3(user.DisplayName ?? user.Username),
                                        Text.Muted($"@{user.Username}{(user.Email is not null ? $" | {user.Email}" : "")}"),
                                        Layout.Horizontal(
                                            user.RoleNames.Select(r =>
                                                (object)new Callout(r).Variant(CalloutVariant.Info)
                                            ).ToArray().Length > 0
                                                ? new Fragment(user.RoleNames.Select(r =>
                                                    (object)new Callout(r).Variant(CalloutVariant.Info)
                                                ).ToArray())
                                                : (object)Text.Muted("No roles assigned")
                                        ).Gap(1),
                                        new Callout(user.IsActive ? "Active" : "Inactive")
                                            .Variant(user.IsActive ? CalloutVariant.Success : CalloutVariant.Warning)
                                    ).Width(Size.Grow()),
                                    Layout.Horizontal(
                                        new Button(isExpanded ? "Collapse" : "Details", onClick: _ =>
                                            expandedUserId.Set(isExpanded ? null : user.Id))
                                            .Icon(isExpanded ? Icons.ChevronUp : Icons.ChevronDown)
                                            .Variant(ButtonVariant.Outline),
                                        new Button("Password", onClick: _ => changingPasswordUserId.Set(user.Id))
                                            .Icon(Icons.Key).Variant(ButtonVariant.Outline),
                                        new Button("Edit", onClick: _ => editingUserId.Set(user.Id))
                                            .Icon(Icons.Pencil).Variant(ButtonVariant.Outline),
                                        new Button("Delete", onClick: _ =>
                                        {
                                            try
                                            {
                                                userService.DeleteUser(user.Id, user);
                                                client.Toast($"User '{user.Username}' deleted.", "Users");
                                                refreshToken.Refresh();
                                            }
                                            catch (InvalidOperationException ex)
                                            {
                                                client.Toast(ex.Message, "Error");
                                            }
                                        }).Icon(Icons.Trash).Variant(ButtonVariant.Destructive)
                                            .WithConfirm($"Delete user '{user.Username}'?",
                                                "Confirm Delete", confirmLabel: "Delete", destructive: true)
                                    ).Gap(2)
                                ).AlignContent(Align.Center).Width(Size.Full()),

                                isExpanded
                                    ? BuildPermissionsDetail(userService, user)
                                    : null
                            )
                        );
                    })
                ).Gap(3),

            showCreate.Value
                ? new CreateUserDialog(showCreate, vault, userService, client, refreshToken)
                : null,

            editingUserId.Value is not null
                ? new EditUserDialog(editingUserId, vault, userService, client, refreshToken)
                : null,

            changingPasswordUserId.Value is not null
                ? new ChangePasswordDialog(changingPasswordUserId, userService, client, refreshToken)
                : null
        ).Gap(4).Padding(6);
    }

    private static object BuildPermissionsDetail(IUserService userService, User user)
    {
        var permissions = userService.GetEffectivePermissions(user.Id);

        return Layout.Vertical(
            Text.H4("Effective Permissions"),
            permissions.Count == 0
                ? (object)Text.Muted("No permissions resolved from assigned roles.")
                : Layout.Vertical(
                    permissions.Select(kvp =>
                        (object)Layout.Horizontal(
                            Text.Monospaced(kvp.Key),
                            Text.Muted($"=> {kvp.Value}")
                        ).Gap(2)
                    ).ToArray()
                )
        ).Gap(2);
    }
}

public class CreateUserDialog(
    IState<bool> isOpen,
    IKeyVaultService vault,
    IUserService userService,
    IClientProvider client,
    RefreshToken refreshToken) : ViewBase
{
    public override object? Build()
    {
        var form = UseState(() => new UserForm());
        var password = UseState("");
        var selectedRoles = UseState<HashSet<string>>(() => []);

        var validation = !string.IsNullOrEmpty(password.Value)
            ? userService.ValidatePassword(password.Value)
            : null;

        var roles = vault.GetRoles();

        return Layout.Vertical(
            form.Value.ToForm(),

            Layout.Vertical(
                Text.Label("Password (optional)"),
                password.ToPasswordInput("Enter password"),
                Text.Muted(UseService<IOptions<PasswordPolicyOptions>>().Value.GetPolicySummary())
            ).Gap(1),

            validation != null && !validation.IsValid
                ? Layout.Vertical(
                      validation.Errors.Select(e => (object)Text.Muted($"- {e}")).ToArray()
                  ).Gap(1)
                : validation != null
                    ? Text.Muted("Password meets all requirements.")
                    : null,

            Text.H3("Assign Roles"),
            Layout.Vertical(
                roles.Select(role =>
                {
                    var isSelected = selectedRoles.Value.Contains(role.Name);
                    return (object)new Button(
                        $"{(isSelected ? "[x]" : "[ ]")} {role.Name}{(role.Description is not null ? $" — {role.Description}" : "")}",
                        onClick: _ =>
                        {
                            var newSet = new HashSet<string>(selectedRoles.Value);
                            if (isSelected) newSet.Remove(role.Name);
                            else newSet.Add(role.Name);
                            selectedRoles.Set(newSet);
                        }
                    ).Variant(isSelected ? ButtonVariant.Secondary : ButtonVariant.Outline)
                        .Width(Size.Full());
                })
            ).Gap(1),

            new Button("Create User", onClick: _ =>
            {
                if (string.IsNullOrWhiteSpace(form.Value.Username))
                {
                    client.Toast("Username is required.", "Error");
                    return;
                }

                try
                {
                    userService.CreateUser(
                        form.Value.Username,
                        string.IsNullOrWhiteSpace(form.Value.DisplayName) ? null : form.Value.DisplayName,
                        string.IsNullOrWhiteSpace(form.Value.Email) ? null : form.Value.Email,
                        selectedRoles.Value.ToList(),
                        string.IsNullOrWhiteSpace(password.Value) ? null : password.Value);

                    client.Toast($"User '{form.Value.Username}' created.", "Users");
                    isOpen.Set(false);
                    refreshToken.Refresh();
                }
                catch (ArgumentException ex)
                {
                    client.Toast(ex.Message, "Error");
                }
            }).Variant(ButtonVariant.Primary).Icon(Icons.Plus)
        ).Gap(4).ToDialog(isOpen, "Create User");
    }
}

public class EditUserDialog(
    IState<string?> editingUserId,
    IKeyVaultService vault,
    IUserService userService,
    IClientProvider client,
    RefreshToken refreshToken) : ViewBase
{
    public override object? Build()
    {
        var user = vault.GetUser(editingUserId.Value!);
        if (user is null)
        {
            editingUserId.Set(null);
            return null;
        }

        var form = UseState(() => new UserForm
        {
            Username = user.Username,
            DisplayName = user.DisplayName ?? "",
            Email = user.Email ?? ""
        });
        var selectedRoles = UseState(() => new HashSet<string>(user.RoleNames));
        var isActive = UseState(user.IsActive);
        var isOpen = UseState(true);

        var roles = vault.GetRoles();

        return Layout.Vertical(
            form.Value.ToForm(),

            Layout.Horizontal(
                Text.H3("Active"),
                new Button(isActive.Value ? "Active" : "Inactive", onClick: _ => isActive.Set(!isActive.Value))
                    .Variant(isActive.Value ? ButtonVariant.Primary : ButtonVariant.Outline)
            ).Gap(2).AlignContent(Align.Center),

            Text.H3("Assign Roles"),
            Layout.Vertical(
                roles.Select(role =>
                {
                    var isSelected = selectedRoles.Value.Contains(role.Name);
                    return (object)new Button(
                        $"{(isSelected ? "[x]" : "[ ]")} {role.Name}{(role.Description is not null ? $" — {role.Description}" : "")}",
                        onClick: _ =>
                        {
                            var newSet = new HashSet<string>(selectedRoles.Value);
                            if (isSelected) newSet.Remove(role.Name);
                            else newSet.Add(role.Name);
                            selectedRoles.Set(newSet);
                        }
                    ).Variant(isSelected ? ButtonVariant.Secondary : ButtonVariant.Outline)
                        .Width(Size.Full());
                })
            ).Gap(1),

            new Button("Save Changes", onClick: _ =>
            {
                if (string.IsNullOrWhiteSpace(form.Value.Username))
                {
                    client.Toast("Username is required.", "Error");
                    return;
                }

                user.Username = form.Value.Username;
                user.DisplayName = string.IsNullOrWhiteSpace(form.Value.DisplayName) ? null : form.Value.DisplayName;
                user.Email = string.IsNullOrWhiteSpace(form.Value.Email) ? null : form.Value.Email;
                user.RoleNames = selectedRoles.Value.ToList();

                if (user.IsActive && !isActive.Value)
                {
                    userService.DeactivateUser(user.Id, user);
                }
                else if (!user.IsActive && isActive.Value)
                {
                    userService.ReactivateUser(user.Id, user);
                }
                else
                {
                    user.IsActive = isActive.Value;
                    vault.UpdateUser(user);
                }

                client.Toast($"User '{user.Username}' updated.", "Users");
                editingUserId.Set(null);
                refreshToken.Refresh();
            }).Variant(ButtonVariant.Primary).Icon(Icons.Check)
        ).Gap(4).ToDialog(isOpen, "Edit User");
    }
}

public class ChangePasswordDialog(
    IState<string?> changingPasswordUserId,
    IUserService userService,
    IClientProvider client,
    RefreshToken refreshToken) : ViewBase
{
    public override object? Build()
    {
        var newPassword = UseState("");
        var confirmPassword = UseState("");
        var isOpen = UseState(true);

        var validation = !string.IsNullOrEmpty(newPassword.Value)
            ? userService.ValidatePassword(newPassword.Value)
            : null;

        var passwordPolicy = UseService<IOptions<PasswordPolicyOptions>>();

        return Layout.Vertical(
            Text.Muted(passwordPolicy.Value.GetPolicySummary()),

            Layout.Vertical(
                Text.Label("New Password"),
                newPassword.ToPasswordInput("Enter new password")
            ).Gap(1),

            Layout.Vertical(
                Text.Label("Confirm Password"),
                confirmPassword.ToPasswordInput("Confirm new password")
            ).Gap(1),

            validation != null && !validation.IsValid
                ? Layout.Vertical(
                      validation.Errors.Select(e => (object)Text.Muted($"- {e}")).ToArray()
                  ).Gap(1)
                : validation != null
                    ? Text.Muted("Password meets all requirements.")
                    : null,

            new Button("Change Password", onClick: _ =>
            {
                if (string.IsNullOrWhiteSpace(newPassword.Value))
                {
                    client.Toast("Password cannot be empty.", "Error");
                    return;
                }

                if (newPassword.Value != confirmPassword.Value)
                {
                    client.Toast("Passwords do not match.", "Error");
                    return;
                }

                try
                {
                    userService.SetPassword(changingPasswordUserId.Value!, newPassword.Value);
                    client.Toast("Password changed successfully.", "Users");
                    changingPasswordUserId.Set(null);
                    refreshToken.Refresh();
                }
                catch (ArgumentException ex)
                {
                    client.Toast(ex.Message, "Error");
                }
            }).Variant(ButtonVariant.Primary).Icon(Icons.Key)
        ).Gap(4).ToDialog(isOpen, "Change Password");
    }
}
