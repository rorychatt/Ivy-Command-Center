using IvyCommandCenter.Models;
using IvyCommandCenter.Services;
using NSubstitute;
using Xunit;

namespace Ivy.CommandCenter.Tests;

public class ScopedKeyServiceTests
{
    private readonly IKeyVaultService _vault = Substitute.For<IKeyVaultService>();
    private readonly ScopedKeyService _sut;

    public ScopedKeyServiceTests()
    {
        _sut = new ScopedKeyService(_vault);
    }

    [Fact]
    public void ValidateAccess_ValidTokenMatchingPermission_ReturnsTrue()
    {
        var key = new ScopedKey
        {
            Token = "test-token",
            IsRevoked = false,
            ExpiresAt = DateTime.UtcNow.AddDays(1),
            Permissions = [new Permission { ResourceId = "res1", AllowedActions = AllowedActions.Read }]
        };
        _vault.GetScopedKeys(null).Returns([key]);

        var result = _sut.ValidateAccess("test-token", "res1", AllowedActions.Read);

        Assert.True(result);
    }

    [Fact]
    public void ValidateAccess_ExpiredKey_ReturnsFalse()
    {
        var key = new ScopedKey
        {
            Token = "test-token",
            IsRevoked = false,
            ExpiresAt = DateTime.UtcNow.AddDays(-1),
            Permissions = [new Permission { ResourceId = "res1", AllowedActions = AllowedActions.Read }]
        };
        _vault.GetScopedKeys(null).Returns([key]);

        var result = _sut.ValidateAccess("test-token", "res1", AllowedActions.Read);

        Assert.False(result);
    }

    [Fact]
    public void ValidateAccess_RevokedKey_ReturnsFalse()
    {
        var key = new ScopedKey
        {
            Token = "test-token",
            IsRevoked = true,
            ExpiresAt = DateTime.UtcNow.AddDays(1),
            Permissions = [new Permission { ResourceId = "res1", AllowedActions = AllowedActions.Read }]
        };
        _vault.GetScopedKeys(null).Returns([key]);

        var result = _sut.ValidateAccess("test-token", "res1", AllowedActions.Read);

        Assert.False(result);
    }

    [Fact]
    public void ValidateAccess_UnknownToken_ReturnsFalse()
    {
        _vault.GetScopedKeys(null).Returns([]);

        var result = _sut.ValidateAccess("unknown-token", "res1", AllowedActions.Read);

        Assert.False(result);
    }

    [Fact]
    public void ValidateAccess_NoMatchingResourceId_ReturnsFalse()
    {
        var key = new ScopedKey
        {
            Token = "test-token",
            IsRevoked = false,
            ExpiresAt = DateTime.UtcNow.AddDays(1),
            Permissions = [new Permission { ResourceId = "res1", AllowedActions = AllowedActions.Read }]
        };
        _vault.GetScopedKeys(null).Returns([key]);

        var result = _sut.ValidateAccess("test-token", "res-other", AllowedActions.Read);

        Assert.False(result);
    }

    [Fact]
    public void ValidateAccess_PartialActionFlag_ReturnsFalse()
    {
        var key = new ScopedKey
        {
            Token = "test-token",
            IsRevoked = false,
            ExpiresAt = DateTime.UtcNow.AddDays(1),
            Permissions = [new Permission { ResourceId = "res1", AllowedActions = AllowedActions.Read }]
        };
        _vault.GetScopedKeys(null).Returns([key]);

        var result = _sut.ValidateAccess("test-token", "res1", AllowedActions.Read | AllowedActions.Write);

        Assert.False(result);
    }

    [Fact]
    public void ValidateAccess_SupersetActionFlag_ReturnsTrue()
    {
        var key = new ScopedKey
        {
            Token = "test-token",
            IsRevoked = false,
            ExpiresAt = DateTime.UtcNow.AddDays(1),
            Permissions = [new Permission { ResourceId = "res1", AllowedActions = AllowedActions.All }]
        };
        _vault.GetScopedKeys(null).Returns([key]);

        var result = _sut.ValidateAccess("test-token", "res1", AllowedActions.Read);

        Assert.True(result);
    }

    [Fact]
    public void CreateScopedKey_ValidMasterKey_ReturnsKey()
    {
        var masterKey = new MasterKey { Id = "mk1", Name = "Test" };
        _vault.GetMasterKey("mk1").Returns(masterKey);

        var permissions = new List<Permission>
        {
            new() { ResourceId = "res1", AllowedActions = AllowedActions.Read }
        };

        var result = _sut.CreateScopedKey("mk1", "Test Key", permissions, DateTime.UtcNow.AddDays(30));

        Assert.Equal("mk1", result.MasterKeyId);
        Assert.Equal("Test Key", result.Label);
        Assert.Single(result.Permissions);
        _vault.Received(1).AddScopedKey(Arg.Any<ScopedKey>());
    }

    [Fact]
    public void CreateScopedKey_InvalidMasterKey_ThrowsArgumentException()
    {
        _vault.GetMasterKey("invalid").Returns((MasterKey?)null);

        Assert.Throws<ArgumentException>(() =>
            _sut.CreateScopedKey("invalid", "Test Key", [], null));
    }
}
