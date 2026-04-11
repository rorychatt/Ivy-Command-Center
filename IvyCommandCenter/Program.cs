using Ivy;
using Microsoft.Extensions.DependencyInjection;
using IvyCommandCenter.Auth;
using IvyCommandCenter.Services;

var server = new Server();
server.UseHotReload();
server.Services.AddSingleton<EncryptionService>();
server.Services.AddSingleton<IEncryptionService>(sp => sp.GetRequiredService<EncryptionService>());
server.Services.AddSingleton<IVaultStore, JsonFileVaultStore>();
server.Services.AddSingleton<IKeyVaultService, KeyVaultService>();
server.Services.AddSingleton<UserService>();
server.Services.AddSingleton<ScopedKeyService>();
server.Services.AddSingleton<PermissionService>();
server.Services.AddSingleton(new KeyRotationPolicy { MaxAgeDays = 0, AutoRotate = false });
server.UseAuth<CommandCenterAuthProvider>();
server.AddAppsFromAssembly();
server.UseAppShell(new AppShellSettings().UseTabs(preventDuplicates: true));

// Check key rotation policy on startup (using real DI container, not a duplicate)
server.UseWebApplication(app =>
{
    KeyRotationCheckService.CheckAndRotate(
        app.Services.GetRequiredService<EncryptionService>(),
        app.Services.GetRequiredService<KeyVaultService>(),
        app.Services.GetRequiredService<KeyRotationPolicy>());

    // Seed default admin password if the admin user has no password hash
    var vault = app.Services.GetRequiredService<IKeyVaultService>();
    var userService = app.Services.GetRequiredService<UserService>();
    var admin = vault.GetUsers().FirstOrDefault(u => u.Username == "admin");
    if (admin is not null && string.IsNullOrEmpty(admin.PasswordHash))
    {
        userService.SetPassword(admin.Id, "admin");
        Console.WriteLine("WARNING: Default admin password set to 'admin'. Change it immediately.");
    }
});

await server.RunAsync();
