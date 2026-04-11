using Ivy;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Ivy.CommandCenter.Services;

var server = new Server();
server.UseHotReload();
server.Services.AddLogging();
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

// Check key rotation policy and default credentials on startup (using real DI container, not a duplicate)
server.UseWebApplication(app =>
{
    KeyRotationCheckService.CheckAndRotate(
        app.Services.GetRequiredService<IEncryptionService>(),
        app.Services.GetRequiredService<IKeyVaultService>(),
        app.Services.GetRequiredService<KeyRotationPolicy>());

    var vault = app.Services.GetRequiredService<KeyVaultService>();
    if (vault.IsUsingDefaultCredentials())
    {
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine("WARNING: Default admin credentials are still in use. Change them before deploying to production.");
        Console.ResetColor();
    }
});

await server.RunAsync();
