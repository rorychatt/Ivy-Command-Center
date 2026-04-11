using Ivy;
using Microsoft.Extensions.DependencyInjection;
using IvyCommandCenter.Services;

var server = new Server();
server.UseHotReload();
server.Services.AddSingleton<EncryptionService>();
server.Services.AddSingleton<IEncryptionService>(sp => sp.GetRequiredService<EncryptionService>());
server.Services.AddSingleton<IVaultStore, JsonFileVaultStore>();
server.Services.AddSingleton<IKeyVaultService, KeyVaultService>();
server.Services.AddSingleton<IUserService, UserService>();
server.Services.AddSingleton<ScopedKeyService>();
server.Services.AddSingleton<PermissionService>();
server.Services.AddSingleton(new KeyRotationPolicy { MaxAgeDays = 0, AutoRotate = false });
server.UseAuth<BasicAuthProvider>();
server.AddAppsFromAssembly();
server.UseAppShell(new AppShellSettings().UseTabs(preventDuplicates: true));

// Check key rotation policy on startup (using real DI container, not a duplicate)
server.UseWebApplication(app =>
{
    KeyRotationCheckService.CheckAndRotate(
        app.Services.GetRequiredService<EncryptionService>(),
        app.Services.GetRequiredService<KeyVaultService>(),
        app.Services.GetRequiredService<KeyRotationPolicy>());
});

await server.RunAsync();
