using Ivy;
using Ivy.CommandCenter.Services;

namespace IvyCommandCenter.Apps;

[App(icon: Icons.LayoutDashboard, description: "Overview of registered keys and scoped keys", order: 0)]
public class DashboardApp : ViewBase
{
    public override object? Build()
    {
        var vault = UseService<IKeyVaultService>();

        var masterKeys = vault.GetMasterKeys();
        var scopedKeys = vault.GetScopedKeys();
        var resources = vault.GetResources();
        var users = vault.GetUsers();
        var roles = vault.GetRoles();
        var activeScoped = scopedKeys.Where(k => k.IsActive).ToList();
        var recentKeys = scopedKeys.OrderByDescending(k => k.CreatedAt).Take(5).ToList();

        var userService = UseService<IUserService>();
        var isDefault = vault.IsUsingDefaultCredentials();
        var admin = vault.GetUsers().FirstOrDefault(u => u.Username == "admin");
        var hasDefaultPassword = admin is not null && userService.IsDefaultPassword(admin.Id);

        return Layout.Vertical(
            isDefault || hasDefaultPassword
                ? Callout.Warning(
                    hasDefaultPassword
                        ? "Default admin password detected. Change it immediately in the Setup Wizard tab."
                        : "Default credentials detected. Create additional users or change the admin username in the Users tab before deploying to production.",
                    "Security Warning")
                : null,
            Text.H2("Command Center"),
            Layout.Horizontal(
                new Card(
                    Layout.Vertical(
                        Text.H1(masterKeys.Count.ToString()),
                        Text.Muted("Master Keys")
                    )
                ).Width(Size.Grow()),
                new Card(
                    Layout.Vertical(
                        Text.H1(resources.Count.ToString()),
                        Text.Muted("Resources")
                    )
                ).Width(Size.Grow()),
                new Card(
                    Layout.Vertical(
                        Text.H1(activeScoped.Count.ToString()),
                        Text.Muted("Active Scoped Keys")
                    )
                ).Width(Size.Grow()),
                new Card(
                    Layout.Vertical(
                        Text.H1(scopedKeys.Count(k => k.IsRevoked).ToString()),
                        Text.Muted("Revoked")
                    )
                ).Width(Size.Grow()),
                new Card(
                    Layout.Vertical(
                        Text.H1(users.Count.ToString()),
                        Text.Muted("Users")
                    )
                ).Width(Size.Grow()),
                new Card(
                    Layout.Vertical(
                        Text.H1(roles.Count.ToString()),
                        Text.Muted("Roles")
                    )
                ).Width(Size.Grow())
            ).Gap(4),
            new Card(
                recentKeys.Count == 0
                    ? (object)Text.Muted("No scoped keys created yet.")
                    : Layout.Vertical(
                        recentKeys.Select(k =>
                        {
                            var masterKey = vault.GetMasterKey(k.MasterKeyId);
                            var status = k.IsRevoked ? "Revoked" : k.IsExpired ? "Expired" : "Active";
                            return new ListItem(
                                title: k.Label,
                                subtitle: $"{masterKey?.Provider ?? "Unknown"} | {status} | Created {k.CreatedAt:yyyy-MM-dd}"
                            );
                        })
                    )
            ).Title("Recent Scoped Keys")
        ).Gap(4).Padding(6);
    }
}
