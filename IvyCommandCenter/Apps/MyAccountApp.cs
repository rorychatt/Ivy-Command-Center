using Ivy;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;
using Microsoft.Extensions.Options;

namespace IvyCommandCenter.Apps;

[App(icon: Icons.User, description: "Manage your account settings", order: 1)]
public class MyAccountApp : ViewBase
{
    public override object? Build()
    {
        var auth = UseService<IAuthService>();
        var vault = UseService<IKeyVaultService>();
        var userService = UseService<IUserService>();
        var client = UseService<IClientProvider>();
        var refreshToken = UseRefreshToken();
        var showChangePassword = UseState(false);

        var userInfo = auth.GetUserInfoAsync().Result;
        var username = userInfo?.Id;
        var user = username is not null
            ? vault.GetUsers().FirstOrDefault(u => u.Username.Equals(username, StringComparison.OrdinalIgnoreCase))
            : null;

        if (user is null)
        {
            return Layout.Vertical(
                Text.H2("My Account"),
                new Callout("Unable to resolve current user.").Variant(CalloutVariant.Warning)
            ).Gap(4).Padding(6);
        }

        return Layout.Vertical(
            Text.H2("My Account"),
            new Card(
                Layout.Vertical(
                    Layout.Horizontal(
                        Text.Label("Username"), Text.Monospaced(user.Username)
                    ).Gap(2),
                    user.DisplayName is not null
                        ? Layout.Horizontal(
                            Text.Label("Display Name"), Text.Literal(user.DisplayName)
                        ).Gap(2)
                        : null,
                    user.Email is not null
                        ? Layout.Horizontal(
                            Text.Label("Email"), Text.Literal(user.Email)
                        ).Gap(2)
                        : null,
                    Layout.Horizontal(
                        Text.Label("Roles"),
                        user.RoleNames.Count > 0
                            ? new Fragment(user.RoleNames.Select(r =>
                                (object)new Callout(r).Variant(CalloutVariant.Info)).ToArray())
                            : (object)Text.Muted("No roles assigned")
                    ).Gap(2),
                    Layout.Horizontal(
                        Text.Label("Password Last Changed"),
                        user.PasswordChangedAt is not null
                            ? Text.Literal(user.PasswordChangedAt.Value.ToString("g"))
                            : Text.Muted("Never")
                    ).Gap(2)
                ).Gap(2)
            ).Title("Account Information"),

            new Button("Change Password", onClick: _ => showChangePassword.Set(true))
                .Icon(Icons.Key).Variant(ButtonVariant.Outline),

            showChangePassword.Value
                ? new SelfServiceChangePasswordDialog(showChangePassword, userService, client, refreshToken, user.Username)
                : null
        ).Gap(4).Padding(6);
    }
}

public class SelfServiceChangePasswordDialog(
    IState<bool> isOpen,
    IUserService userService,
    IClientProvider client,
    RefreshToken refreshToken,
    string username) : ViewBase
{
    public override object? Build()
    {
        var currentPassword = UseState("");
        var newPassword = UseState("");
        var confirmPassword = UseState("");

        var validation = !string.IsNullOrEmpty(newPassword.Value)
            ? userService.ValidatePassword(newPassword.Value)
            : null;

        var passwordPolicy = UseService<IOptions<PasswordPolicyOptions>>();

        return Layout.Vertical(
            Layout.Vertical(
                Text.Label("Current Password"),
                currentPassword.ToPasswordInput("Enter current password")
            ).Gap(1),

            Text.Muted(passwordPolicy.Value.GetPolicySummary()),

            Layout.Vertical(
                Text.Label("New Password"),
                newPassword.ToPasswordInput("Enter new password")
            ).Gap(1),

            validation != null && !validation.IsValid
                ? Layout.Vertical(
                      validation.Errors.Select(e => (object)Text.Muted($"- {e}")).ToArray()
                  ).Gap(1)
                : validation != null
                    ? Text.Muted("Password meets all requirements.")
                    : null,

            Layout.Vertical(
                Text.Label("Confirm New Password"),
                confirmPassword.ToPasswordInput("Confirm new password")
            ).Gap(1),

            new Button("Change Password", onClick: _ =>
            {
                if (string.IsNullOrWhiteSpace(currentPassword.Value))
                {
                    client.Toast("Current password is required.", "Error");
                    return;
                }

                if (string.IsNullOrWhiteSpace(newPassword.Value))
                {
                    client.Toast("New password cannot be empty.", "Error");
                    return;
                }

                if (newPassword.Value != confirmPassword.Value)
                {
                    client.Toast("Passwords do not match.", "Error");
                    return;
                }

                try
                {
                    userService.ChangeOwnPassword(username, currentPassword.Value, newPassword.Value);
                    client.Toast("Password changed successfully.", "Account");
                    isOpen.Set(false);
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
