using Ivy;
using Ivy.CommandCenter.Services;

namespace IvyCommandCenter.Apps;

[App(icon: Icons.ShieldCheck, description: "First-run setup wizard", order: -1)]
public class SetupWizardApp : ViewBase
{
    public override object? Build()
    {
        var vault = UseService<IKeyVaultService>();
        var userService = UseService<IUserService>();
        var client = UseService<IClientProvider>();

        var newPassword = UseState("");
        var confirmPassword = UseState("");
        var error = UseState<string?>(null);
        var completed = UseState(false);

        if (completed.Value)
        {
            return Layout.Vertical(
                Callout.Success("Setup complete! You can now use the Command Center.", "Setup Complete"),
                Text.Muted("Redirecting to dashboard...")
            ).Gap(4).Padding(6);
        }

        var admin = vault.GetUsers().FirstOrDefault(u => u.Username == "admin");
        if (admin is null)
        {
            return Callout.Warning("No admin user found. Please contact support.", "Setup Error");
        }

        return Layout.Vertical(
            Text.H2("Welcome to Ivy Command Center"),
            Callout.Warning(
                "Default credentials detected. You must change the admin password before continuing.",
                "First-Run Setup"),
            new Card(
                Layout.Vertical(
                    Text.H3("Change Admin Password"),
                    Text.Muted("Password must be at least 8 characters and cannot be \"admin\"."),
                    newPassword.ToPasswordInput().WithField().Label("New Password"),
                    confirmPassword.ToPasswordInput().WithField().Label("Confirm Password"),
                    error.Value is not null
                        ? Callout.Error(error.Value, "Validation Error")
                        : null,
                    new Button("Complete Setup", onClick: _ =>
                    {
                        if (string.IsNullOrWhiteSpace(newPassword.Value))
                        {
                            error.Set("Password cannot be empty.");
                            return;
                        }

                        if (newPassword.Value == "admin")
                        {
                            error.Set("Password cannot be \"admin\".");
                            return;
                        }

                        if (newPassword.Value.Length < 8)
                        {
                            error.Set("Password must be at least 8 characters.");
                            return;
                        }

                        if (newPassword.Value != confirmPassword.Value)
                        {
                            error.Set("Passwords do not match.");
                            return;
                        }

                        userService.SetPassword(admin.Id, newPassword.Value);
                        vault.CompleteSetup();
                        error.Set(null);
                        completed.Set(true);
                        client.Toast("Admin password changed successfully.", "Setup");
                    }).Variant(ButtonVariant.Primary).Icon(Icons.Check)
                ).Gap(4)
            )
        ).Gap(4).Padding(6);
    }
}
