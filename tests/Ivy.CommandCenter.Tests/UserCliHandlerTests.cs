using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;
using IvyCommandCenter.CliCommands;

namespace Ivy.CommandCenter.Tests;

public class UserCliHandlerTests : IDisposable
{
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
        var cacheInvalidator = new DeferredCacheInvalidator();
        var userService = new UserService(vault, config, cacheInvalidator, Options.Create(new PasswordPolicyOptions()));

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
        var args = new[] { "--add-user", "testuser", "--password", "pass1234", "--role", "Admin" };

        var handled = UserCliHandler.TryHandle(args, _serviceProvider);

        Assert.True(handled);
        var user = _vault.GetUsers().FirstOrDefault(u => u.Username == "testuser");
        Assert.NotNull(user);
        Assert.Contains("Admin", user.RoleNames);
        Assert.True(_userService.VerifyPassword("testuser", "pass1234"));
    }

    [Fact]
    public void SetPassword_ValidArgs_UpdatesPassword()
    {
        _userService.CreateUser("testuser", null, null, ["Admin"], "oldpass1");

        var args = new[] { "--set-password", "testuser", "newpass1" };

        var handled = UserCliHandler.TryHandle(args, _serviceProvider);

        Assert.True(handled);
        Assert.True(_userService.VerifyPassword("testuser", "newpass1"));
        Assert.False(_userService.VerifyPassword("testuser", "oldpass1"));
    }

    [Fact]
    public void AddUser_DuplicateUsername_ReturnsError()
    {
        // "admin" is seeded by default
        var args = new[] { "--add-user", "admin", "--password", "pass1234", "--role", "Admin" };

        var handled = UserCliHandler.TryHandle(args, _serviceProvider);

        Assert.True(handled);
        Assert.NotEqual(0, Environment.ExitCode);
        // Reset for other tests
        Environment.ExitCode = 0;
    }

    [Fact]
    public void SetPassword_UnknownUser_ReturnsError()
    {
        var args = new[] { "--set-password", "nonexistent", "newpass1" };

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

    [Fact]
    public void ListUsers_ReturnsAllUsers()
    {
        _userService.CreateUser("alice", null, null, ["Admin"], "password1");
        _userService.CreateUser("bob", null, null, ["Admin"], "password2");

        var args = new[] { "--list-users" };

        var handled = UserCliHandler.TryHandle(args, _serviceProvider);

        Assert.True(handled);
        Assert.Equal(0, Environment.ExitCode);
    }

    [Fact]
    public void DeleteUser_ValidUsername_RemovesUser()
    {
        _userService.CreateUser("alice", null, null, ["Admin"], "password1");
        _userService.CreateUser("toremove", null, null, ["Admin"], "password2");

        var args = new[] { "--delete-user", "toremove" };

        var handled = UserCliHandler.TryHandle(args, _serviceProvider);

        Assert.True(handled);
        Assert.Equal(0, Environment.ExitCode);
        Assert.Null(_vault.GetUsers().FirstOrDefault(u => u.Username == "toremove"));
    }

    [Fact]
    public void DeleteUser_UnknownUsername_ReturnsError()
    {
        var args = new[] { "--delete-user", "nonexistent" };

        var handled = UserCliHandler.TryHandle(args, _serviceProvider);

        Assert.True(handled);
        Assert.NotEqual(0, Environment.ExitCode);
        Environment.ExitCode = 0;
    }

    [Fact]
    public void DeleteUser_LastAdmin_ReturnsError()
    {
        // The vault seeds an "admin" user by default — ensure it's the only admin
        var adminUser = _vault.GetUsers().FirstOrDefault(u =>
            u.Username.Equals("admin", StringComparison.OrdinalIgnoreCase));
        Assert.NotNull(adminUser);

        var args = new[] { "--delete-user", "admin" };

        var handled = UserCliHandler.TryHandle(args, _serviceProvider);

        Assert.True(handled);
        Assert.NotEqual(0, Environment.ExitCode);
        // User should still exist
        Assert.NotNull(_vault.GetUsers().FirstOrDefault(u =>
            u.Username.Equals("admin", StringComparison.OrdinalIgnoreCase)));
        Environment.ExitCode = 0;
    }

    [Fact]
    public void DeleteUser_MissingUsername_ReturnsError()
    {
        var args = new[] { "--delete-user" };

        var handled = UserCliHandler.TryHandle(args, _serviceProvider);

        Assert.True(handled);
        Assert.NotEqual(0, Environment.ExitCode);
        Environment.ExitCode = 0;
    }

    [Fact]
    public void Help_PrintsUsageSummary()
    {
        var originalOut = Console.Out;
        using var sw = new StringWriter();
        Console.SetOut(sw);

        try
        {
            var args = new[] { "--help" };

            var handled = UserCliHandler.TryHandle(args, _serviceProvider);

            Assert.True(handled);
            Assert.Equal(0, Environment.ExitCode);

            var output = sw.ToString();
            Assert.Contains("--add-user", output);
            Assert.Contains("--set-password", output);
            Assert.Contains("--list-users", output);
            Assert.Contains("--delete-user", output);
            Assert.Contains("--help", output);
        }
        finally
        {
            Console.SetOut(originalOut);
        }
    }
}
