using IvyCommandCenter.Models;
using IvyCommandCenter.Services;
using NSubstitute;
using Xunit;

namespace Ivy.CommandCenter.Tests;

public class PermissionServiceTests
{
    private readonly IKeyVaultService _vault = Substitute.For<IKeyVaultService>();
    private readonly PermissionService _sut;

    public PermissionServiceTests()
    {
        _sut = new PermissionService(_vault);
    }

    [Fact]
    public void BuildPermissions_ValidResourceIds_ReturnsPermissions()
    {
        _vault.GetResource("res1").Returns(new Resource { Id = "res1", Name = "DB1" });
        _vault.GetResource("res2").Returns(new Resource { Id = "res2", Name = "DB2" });

        var result = _sut.BuildPermissions(["res1", "res2"], AllowedActions.Read);

        Assert.Equal(2, result.Count);
        Assert.All(result, p => Assert.Equal(AllowedActions.Read, p.AllowedActions));
    }

    [Fact]
    public void BuildPermissions_SomeInvalidIds_FiltersOutInvalid()
    {
        _vault.GetResource("res1").Returns(new Resource { Id = "res1", Name = "DB1" });
        _vault.GetResource("invalid").Returns((Resource?)null);

        var result = _sut.BuildPermissions(["res1", "invalid"], AllowedActions.Read);

        Assert.Single(result);
        Assert.Equal("res1", result[0].ResourceId);
    }

    [Fact]
    public void BuildPermissions_AllInvalidIds_ReturnsEmpty()
    {
        _vault.GetResource("bad1").Returns((Resource?)null);
        _vault.GetResource("bad2").Returns((Resource?)null);

        var result = _sut.BuildPermissions(["bad1", "bad2"], AllowedActions.Read);

        Assert.Empty(result);
    }

    [Fact]
    public void ResolvePermissions_AllResourcesExist_ReturnsDictionary()
    {
        _vault.GetResource("res1").Returns(new Resource { Id = "res1", Name = "Database" });
        _vault.GetResource("res2").Returns(new Resource { Id = "res2", Name = "API" });

        var scopedKey = new ScopedKey
        {
            Permissions =
            [
                new Permission { ResourceId = "res1", AllowedActions = AllowedActions.Read },
                new Permission { ResourceId = "res2", AllowedActions = AllowedActions.Write }
            ]
        };

        var result = _sut.ResolvePermissions(scopedKey);

        Assert.Equal(2, result.Count);
        Assert.Equal(AllowedActions.Read, result["Database"]);
        Assert.Equal(AllowedActions.Write, result["API"]);
    }

    [Fact]
    public void ResolvePermissions_SomeResourcesMissing_SkipsMissing()
    {
        _vault.GetResource("res1").Returns(new Resource { Id = "res1", Name = "Database" });
        _vault.GetResource("deleted").Returns((Resource?)null);

        var scopedKey = new ScopedKey
        {
            Permissions =
            [
                new Permission { ResourceId = "res1", AllowedActions = AllowedActions.Read },
                new Permission { ResourceId = "deleted", AllowedActions = AllowedActions.Write }
            ]
        };

        var result = _sut.ResolvePermissions(scopedKey);

        Assert.Single(result);
        Assert.Equal(AllowedActions.Read, result["Database"]);
    }

    [Fact]
    public void ResolvePermissions_EmptyPermissions_ReturnsEmptyDict()
    {
        var scopedKey = new ScopedKey { Permissions = [] };

        var result = _sut.ResolvePermissions(scopedKey);

        Assert.Empty(result);
    }
}
