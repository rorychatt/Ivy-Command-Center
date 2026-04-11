using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;
using IvyCommandCenter.CliCommands;

namespace Ivy.CommandCenter.Tests;

public class UserCliHandlerTests : IDisposable
{
    private class NullUserCacheInvalidator : IUserCacheInvalidator
    {
        public void InvalidateUserCache(string? userId = null) { }
    }

    private readonly string _tempDir;
    private readonly ServiceProvider _serviceProvider;
    private readonly IKeyVaultService _vault;
    private readonly IUserService _userService;

    public UserCliHandlerTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"icc-cli-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        var encryption = new EncryptionService(RandomNumberGenerator.GetBytes(32));
        var vaultPath = Path.Combine(_tempDir, "vault.json");
        var store = new JsonFileVaultStore(encryption, NullLogger<JsonFileVaultStore>.Instance, _tempDir, vaultPath);
        var vault = new KeyVaultService(store, encryption);
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["BasicAuth:HashSecret"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
            })
            .Build();
        var cacheInvalidator = new NullUserCacheInvalidator();
        var userService = new UserService(vault, config, cacheInvalidator);

        var services = new ServiceCollection();
        services.AddSingleton<IKeyVaultService>(vault);
        services.AddSingleton<IUserService>(userService);
        _serviceProvider = services.BuildServiceProvider();
        _vault = vault;
        _userService = userService;
    }

    public void Dispose()
    {
        _serviceProvider.Dispose();
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, true);
    }

    [Fact]
    public void AddUser_ValidArgs_CreatesUserInVault()
    {
        var args = new[] { "--add-user", "testuser", "--password", "pass123", "--role", "Admin" };

        var handled = UserCliHandler.TryHandle(args, _serviceProvider);

        Assert.True(handled);
        var user = _vault.GetUsers().FirstOrDefault(u => u.Username == "testuser");
        Assert.NotNull(user);
        Assert.Contains("Admin", user.RoleNames);
        Assert.True(_userService.VerifyPassword("testuser", "pass123"));
    }

    [Fact]
    public void SetPassword_ValidArgs_UpdatesPassword()
    {
        _userService.CreateUser("testuser", null, null, ["Admin"], "oldpass");

        var args = new[] { "--set-password", "testuser", "newpass" };

        var handled = UserCliHandler.TryHandle(args, _serviceProvider);

        Assert.True(handled);
        Assert.True(_userService.VerifyPassword("testuser", "newpass"));
        Assert.False(_userService.VerifyPassword("testuser", "oldpass"));
    }

    [Fact]
    public void AddUser_DuplicateUsername_ReturnsError()
    {
        // "admin" is seeded by default
        var args = new[] { "--add-user", "admin", "--password", "pass123", "--role", "Admin" };

        var handled = UserCliHandler.TryHandle(args, _serviceProvider);

        Assert.True(handled);
        Assert.NotEqual(0, Environment.ExitCode);
        // Reset for other tests
        Environment.ExitCode = 0;
    }

    [Fact]
    public void SetPassword_UnknownUser_ReturnsError()
    {
        var args = new[] { "--set-password", "nonexistent", "newpass" };

        var handled = UserCliHandler.TryHandle(args, _serviceProvider);

        Assert.True(handled);
        Assert.NotEqual(0, Environment.ExitCode);
        // Reset for other tests
        Environment.ExitCode = 0;
    }

    [Fact]
    public void NoCliArgs_ReturnsFalse()
    {
        var args = Array.Empty<string>();

        var handled = UserCliHandler.TryHandle(args, _serviceProvider);

        Assert.False(handled);
    }
}
