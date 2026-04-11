using Ivy;
using Microsoft.Extensions.DependencyInjection;
using IvyCommandCenter.Services;

var server = new Server();
server.UseHotReload();
server.Services.AddSingleton<EncryptionService>();
server.Services.AddSingleton<IVaultStore, JsonFileVaultStore>();
server.Services.AddSingleton<KeyVaultService>();
server.Services.AddSingleton<UserService>();
server.Services.AddSingleton<ScopedKeyService>();
server.Services.AddSingleton<PermissionService>();
server.UseAuth<BasicAuthProvider>();
server.AddAppsFromAssembly();
server.UseAppShell(new AppShellSettings().UseTabs(preventDuplicates: true));
await server.RunAsync();
