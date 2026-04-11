using Ivy;
using Microsoft.Extensions.DependencyInjection;
using IvyCommandCenter.Services;

var server = new Server();
server.UseHotReload();
server.Services.AddSingleton<EncryptionService>();
server.Services.AddSingleton<IVaultStore, JsonFileVaultStore>();
server.Services.AddSingleton<IKeyVaultService, KeyVaultService>();
server.Services.AddSingleton<UserService>();
server.Services.AddSingleton<ScopedKeyService>();
server.Services.AddSingleton<PermissionService>();
server.Services.AddSingleton(new KeyRotationPolicy { MaxAgeDays = 0, AutoRotate = false });
server.UseAuth<BasicAuthProvider>();
server.AddAppsFromAssembly();
server.UseAppShell(new AppShellSettings().UseTabs(preventDuplicates: true));

// Check key rotation policy on startup
var sp = server.Services.BuildServiceProvider();
KeyRotationCheckService.CheckAndRotate(
    sp.GetRequiredService<EncryptionService>(),
    sp.GetRequiredService<KeyVaultService>(),
    sp.GetRequiredService<KeyRotationPolicy>());

var vault = sp.GetRequiredService<KeyVaultService>();
if (vault.IsUsingDefaultCredentials())
{
    Console.ForegroundColor = ConsoleColor.Yellow;
    Console.WriteLine("WARNING: Default admin credentials are still in use. Change them before deploying to production.");
    Console.ResetColor();
}

await server.RunAsync();
