using IvyCommandCenter.Models;
using IvyCommandCenter.Services;

namespace Ivy.CommandCenter.Tests;

public class ScopedKeyServiceTests
{
    private readonly InMemoryKeyVaultService _vault = new();
    private readonly ScopedKeyService _service;

    public ScopedKeyServiceTests()
    {
        _service = new ScopedKeyService(_vault);

        _vault.AddMasterKey(new MasterKey { Id = "mk1", Name = "TestKey", Provider = "Test", Value = "secret" });
        _vault.AddResource(new Resource { Id = "r1", MasterKeyId = "mk1", Name = "Database" });
        _vault.AddResource(new Resource { Id = "r2", MasterKeyId = "mk1", Name = "API" });
    }

    [Fact]
    public void ValidateAccess_UnknownToken_ReturnsFalse()
    {
        Assert.False(_service.ValidateAccess("nonexistent-token", "r1", AllowedActions.Read));
    }

    [Fact]
    public void ValidateAccess_RevokedKey_ReturnsFalse()
    {
        var key = new ScopedKey
        {
            MasterKeyId = "mk1",
            Label = "Revoked",
            Token = "revoked-token",
            IsRevoked = true,
            Permissions = [new Permission { ResourceId = "r1", AllowedActions = AllowedActions.All }]
        };
        _vault.AddScopedKey(key);

        Assert.False(_service.ValidateAccess(key.Token, "r1", AllowedActions.Read));
    }

    [Fact]
    public void ValidateAccess_ExpiredKey_ReturnsFalse()
    {
        var key = new ScopedKey
        {
            MasterKeyId = "mk1",
            Label = "Expired",
            Token = "expired-token",
            ExpiresAt = DateTime.UtcNow.AddHours(-1),
            Permissions = [new Permission { ResourceId = "r1", AllowedActions = AllowedActions.All }]
        };
        _vault.AddScopedKey(key);

        Assert.False(_service.ValidateAccess(key.Token, "r1", AllowedActions.Read));
    }

    [Fact]
    public void ValidateAccess_WrongResource_ReturnsFalse()
    {
        var key = new ScopedKey
        {
            MasterKeyId = "mk1",
            Label = "Limited",
            Token = "limited-token",
            Permissions = [new Permission { ResourceId = "r1", AllowedActions = AllowedActions.All }]
        };
        _vault.AddScopedKey(key);

        Assert.False(_service.ValidateAccess(key.Token, "r2", AllowedActions.Read));
    }

    [Fact]
    public void ValidateAccess_InsufficientActions_ReturnsFalse()
    {
        var key = new ScopedKey
        {
            MasterKeyId = "mk1",
            Label = "ReadOnly",
            Token = "readonly-token",
            Permissions = [new Permission { ResourceId = "r1", AllowedActions = AllowedActions.Read }]
        };
        _vault.AddScopedKey(key);

        Assert.False(_service.ValidateAccess(key.Token, "r1", AllowedActions.Write));
    }

    [Fact]
    public void ValidateAccess_ExactActionMatch_ReturnsTrue()
    {
        var key = new ScopedKey
        {
            MasterKeyId = "mk1",
            Label = "ReadOnly",
            Token = "read-token",
            Permissions = [new Permission { ResourceId = "r1", AllowedActions = AllowedActions.Read }]
        };
        _vault.AddScopedKey(key);

        Assert.True(_service.ValidateAccess(key.Token, "r1", AllowedActions.Read));
    }

    [Fact]
    public void ValidateAccess_FlagSubset_ReturnsTrue()
    {
        var key = new ScopedKey
        {
            MasterKeyId = "mk1",
            Label = "AllAccess",
            Token = "all-token",
            Permissions = [new Permission { ResourceId = "r1", AllowedActions = AllowedActions.All }]
        };
        _vault.AddScopedKey(key);

        Assert.True(_service.ValidateAccess(key.Token, "r1", AllowedActions.Write));
    }

    [Fact]
    public void ValidateAccess_MultiplePermissions_MatchesCorrectResource()
    {
        var key = new ScopedKey
        {
            MasterKeyId = "mk1",
            Label = "Multi",
            Token = "multi-token",
            Permissions =
            [
                new Permission { ResourceId = "r1", AllowedActions = AllowedActions.Read },
                new Permission { ResourceId = "r2", AllowedActions = AllowedActions.Write }
            ]
        };
        _vault.AddScopedKey(key);

        Assert.True(_service.ValidateAccess(key.Token, "r1", AllowedActions.Read));
        Assert.False(_service.ValidateAccess(key.Token, "r1", AllowedActions.Write));
        Assert.True(_service.ValidateAccess(key.Token, "r2", AllowedActions.Write));
        Assert.False(_service.ValidateAccess(key.Token, "r2", AllowedActions.Read));
    }

    [Fact]
    public void ValidateAccess_EmptyPermissions_ReturnsFalse()
    {
        var key = new ScopedKey
        {
            MasterKeyId = "mk1",
            Label = "Empty",
            Token = "empty-token",
            Permissions = []
        };
        _vault.AddScopedKey(key);

        Assert.False(_service.ValidateAccess(key.Token, "r1", AllowedActions.Read));
    }

    [Fact]
    public void CreateScopedKey_InvalidMasterKey_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() =>
            _service.CreateScopedKey("nonexistent", "Test", [], null));
    }

    [Fact]
    public void CreateScopedKey_ValidMasterKey_ReturnsKeyWithToken()
    {
        var key = _service.CreateScopedKey("mk1", "TestLabel", [
            new Permission { ResourceId = "r1", AllowedActions = AllowedActions.Read }
        ], DateTime.UtcNow.AddDays(1));

        Assert.NotEmpty(key.Token);
        Assert.Equal("mk1", key.MasterKeyId);
        Assert.Equal("TestLabel", key.Label);
    }
}
