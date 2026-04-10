using Ivy;
using Microsoft.Extensions.DependencyInjection;
using IvyCommandCenter.Services;

var server = new Server();
server.UseHotReload();
server.Services.AddSingleton<KeyVaultService>();
server.Services.AddSingleton<IKeyVaultService>(sp => sp.GetRequiredService<KeyVaultService>());
server.Services.AddSingleton<ScopedKeyService>();
server.Services.AddSingleton<PermissionService>();
server.AddAppsFromAssembly();
server.UseAppShell(new AppShellSettings().UseTabs(preventDuplicates: true));
await server.RunAsync();
