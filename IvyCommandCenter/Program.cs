using Ivy;

var server = new Server();
server.UseHotReload();
server.AddAppsFromAssembly();
server.UseAppShell(new AppShellSettings().UseTabs(preventDuplicates: true));
await server.RunAsync();
