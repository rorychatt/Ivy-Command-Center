using System.Security.Cryptography;
using IvyCommandCenter.Auth;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Ivy.CommandCenter.Tests;

public class CommandCenterAuthProviderTests : IDisposable
{
    private readonly string _tempDir;
    private readonly KeyVaultService _vault;
    private readonly UserService _userService;
    private readonly CommandCenterAuthProvider _authProvider;

    public CommandCenterAuthProviderTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"icc-auth-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);

        var hashSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var jwtSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["BasicAuth:HashSecret"] = hashSecret,
                ["BasicAuth:JwtSecret"] = jwtSecret,
            })
            .Build();

        var encryption = new EncryptionService(RandomNumberGenerator.GetBytes(32));
        var vaultPath = Path.Combine(_tempDir, "vault.json");
        var store = new JsonFileVaultStore(encryption, NullLogger<JsonFileVaultStore>.Instance, _tempDir, vaultPath);
        _vault = new KeyVaultService(store, encryption);
        var scopedKeyService = new ScopedKeyService(_vault, null!, config);
        _userService = new UserService(_vault, config, scopedKeyService, Options.Create(new PasswordPolicyOptions()));
        _authProvider = new CommandCenterAuthProvider(config, _userService);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, true);
    }

    [Fact]
    public async Task Login_ValidVaultUser_ReturnsAuthToken()
    {
        var user = _userService.CreateUser("testuser", "Test", null, ["Admin"], "password123");

        var token = await _authProvider.LoginAsync(null!, "testuser", "password123", CancellationToken.None);

        Assert.NotNull(token);
        Assert.False(string.IsNullOrEmpty(token.AccessToken));
        Assert.False(string.IsNullOrEmpty(token.RefreshToken));
    }

    [Fact]
    public async Task Login_WrongPassword_ReturnsNull()
    {
        _userService.CreateUser("testuser", "Test", null, ["Admin"], "password123");

        var token = await _authProvider.LoginAsync(null!, "testuser", "wrongpassword", CancellationToken.None);

        Assert.Null(token);
    }

    [Fact]
    public async Task Login_InactiveUser_ReturnsNull()
    {
        var user = _userService.CreateUser("testuser", "Test", null, ["Admin"], "password123");
        _userService.DeactivateUser(user.Id);

        var token = await _authProvider.LoginAsync(null!, "testuser", "password123", CancellationToken.None);

        Assert.Null(token);
    }

    [Fact]
    public async Task Login_NonexistentUser_ReturnsNull()
    {
        var token = await _authProvider.LoginAsync(null!, "nobody", "password123", CancellationToken.None);

        Assert.Null(token);
    }

    [Fact]
    public void SetPassword_And_VerifyPassword_Roundtrip()
    {
        var user = _userService.CreateUser("testuser", "Test", null, ["Admin"]);
        _userService.SetPassword(user.Id, "mypassword");

        Assert.True(_userService.VerifyPassword("testuser", "mypassword"));
        Assert.False(_userService.VerifyPassword("testuser", "wrongpassword"));
    }

    [Fact]
    public void CreateUser_WithPassword_StoresHash()
    {
        var user = _userService.CreateUser("testuser", "Test", null, ["Admin"], "password123");

        var stored = _vault.GetUser(user.Id)!;
        Assert.NotNull(stored.PasswordHash);
        Assert.NotEmpty(stored.PasswordHash);
    }
}
