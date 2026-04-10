using Ivy;
using Microsoft.Extensions.DependencyInjection;
using IvyCommandCenter.Models;
using IvyCommandCenter.Services;

var server = new Server();
server.UseHotReload();
server.Services.Configure<KeyVaultOptions>(_ => { });
server.Services.AddSingleton<IKeyVaultService, KeyVaultService>();
server.Services.AddSingleton<ScopedKeyService>();
server.Services.AddSingleton<PermissionService>();
server.AddAppsFromAssembly();
server.UseAppShell(new AppShellSettings().UseTabs(preventDuplicates: true));
await server.RunAsync();
