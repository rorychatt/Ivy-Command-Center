using Ivy;
using Microsoft.Extensions.DependencyInjection;
using IvyCommandCenter.Auth;
using IvyCommandCenter.CliCommands;
using Microsoft.Extensions.Logging;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;

var server = new Server();
server.UseHotReload();
server.Services.AddLogging();
server.Services.Configure<PasswordPolicyOptions>(
    server.Configuration.GetSection("PasswordPolicy"));
server.Services.AddSingleton<EncryptionService>();
server.Services.AddSingleton<IEncryptionService>(sp => sp.GetRequiredService<EncryptionService>());
server.Services.AddSingleton<JsonFileVaultStore>();
server.Services.AddSingleton<IVaultStore>(sp => sp.GetRequiredService<JsonFileVaultStore>());
server.Services.AddSingleton<KeyVaultService>();
server.Services.AddSingleton<IKeyVaultService>(sp => sp.GetRequiredService<KeyVaultService>());
server.Services.AddSingleton<UserService>();
server.Services.AddSingleton<IUserService>(sp => sp.GetRequiredService<UserService>());
server.Services.AddSingleton<ScopedKeyService>();
server.Services.AddSingleton<IUserCacheInvalidator>(sp => sp.GetRequiredService<ScopedKeyService>());
server.Services.AddSingleton(new KeyRotationPolicy { MaxAgeDays = 0, AutoRotate = false });
server.Services.AddSingleton<KeyRotationCheckService>();
server.Services.AddSingleton<BasicAuthSecretCheckService>();
server.UseAuth<CommandCenterAuthProvider>();
server.AddAppsFromAssembly();
server.UseAppShell(new AppShellSettings().UseTabs(preventDuplicates: true));

// Check key rotation policy and default credentials on startup (using real DI container, not a duplicate)
server.UseWebApplication(app =>
{
    // Handle CLI commands before starting the server
    if (UserCliHandler.TryHandle(args, app.Services))
    {
        Environment.Exit(Environment.ExitCode);
        return;
    }

    var rotationService = app.Services.GetRequiredService<KeyRotationCheckService>();
    rotationService.CheckAndRotate(
        app.Services.GetRequiredService<IEncryptionService>(),
        app.Services.GetRequiredService<IKeyVaultService>(),
        app.Services.GetRequiredService<KeyRotationPolicy>());

    var secretCheck = app.Services.GetRequiredService<BasicAuthSecretCheckService>();
    secretCheck.Check(app.Configuration);

    // Seed default admin password if the admin user has no password hash
    var vault = app.Services.GetRequiredService<IKeyVaultService>();
    var userService = app.Services.GetRequiredService<IUserService>();
    var admin = vault.GetUserByUsername("admin");
    if (admin is not null && string.IsNullOrEmpty(admin.PasswordHash))
    {
        userService.SetPassword(admin.Id, "admin", bypassPolicy: true);
        var logger = app.Services.GetRequiredService<ILogger<Program>>();
        logger.LogWarning("Default admin password set to 'admin'. Change it immediately.");
    }
});

await server.RunAsync();
