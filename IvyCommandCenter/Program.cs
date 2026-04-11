using Ivy;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using IvyCommandCenter.Services;

var server = new Server();
server.UseHotReload();
server.Services.AddLogging();
server.Services.AddSingleton<EncryptionService>();
server.Services.AddSingleton<IVaultStore, JsonFileVaultStore>();
server.Services.AddSingleton<KeyVaultService>();
server.Services.AddSingleton<UserService>();
server.Services.AddSingleton<ScopedKeyService>();
server.Services.AddSingleton<PermissionService>();
server.AddAppsFromAssembly();
server.UseAppShell(new AppShellSettings().UseTabs(preventDuplicates: true));
await server.RunAsync();
