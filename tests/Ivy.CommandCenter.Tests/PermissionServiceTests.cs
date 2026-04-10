using IvyCommandCenter.Models;
using IvyCommandCenter.Services;

namespace Ivy.CommandCenter.Tests;

public class PermissionServiceTests
{
    private readonly InMemoryKeyVaultService _vault = new();
    private readonly PermissionService _service;

    public PermissionServiceTests()
    {
        _service = new PermissionService(_vault);

        _vault.AddMasterKey(new MasterKey { Id = "mk1", Name = "TestKey", Provider = "Test", Value = "secret" });
        _vault.AddResource(new Resource { Id = "r1", MasterKeyId = "mk1", Name = "Database" });
        _vault.AddResource(new Resource { Id = "r2", MasterKeyId = "mk1", Name = "API" });
    }

    [Fact]
    public void ResolvePermissions_AllResourcesExist_ReturnsAll()
    {
        var scopedKey = new ScopedKey
        {
            MasterKeyId = "mk1",
            Permissions =
            [
                new Permission { ResourceId = "r1", AllowedActions = AllowedActions.Read },
                new Permission { ResourceId = "r2", AllowedActions = AllowedActions.Write }
            ]
        };

        var result = _service.ResolvePermissions(scopedKey);

        Assert.Equal(2, result.Count);
        Assert.Equal(AllowedActions.Read, result["Database"]);
        Assert.Equal(AllowedActions.Write, result["API"]);
    }

    [Fact]
    public void ResolvePermissions_UnknownResource_SkipsGracefully()
    {
        var scopedKey = new ScopedKey
        {
            MasterKeyId = "mk1",
            Permissions =
            [
                new Permission { ResourceId = "r1", AllowedActions = AllowedActions.Read },
                new Permission { ResourceId = "nonexistent", AllowedActions = AllowedActions.All }
            ]
        };

        var result = _service.ResolvePermissions(scopedKey);

        Assert.Single(result);
        Assert.Equal(AllowedActions.Read, result["Database"]);
    }

    [Fact]
    public void ResolvePermissions_AllResourcesUnknown_ReturnsEmpty()
    {
        var scopedKey = new ScopedKey
        {
            MasterKeyId = "mk1",
            Permissions =
            [
                new Permission { ResourceId = "gone1", AllowedActions = AllowedActions.Read },
                new Permission { ResourceId = "gone2", AllowedActions = AllowedActions.Write }
            ]
        };

        var result = _service.ResolvePermissions(scopedKey);

        Assert.Empty(result);
    }

    [Fact]
    public void ResolvePermissions_EmptyPermissions_ReturnsEmpty()
    {
        var scopedKey = new ScopedKey
        {
            MasterKeyId = "mk1",
            Permissions = []
        };

        var result = _service.ResolvePermissions(scopedKey);

        Assert.Empty(result);
    }

    [Fact]
    public void BuildPermissions_AllResourcesValid_ReturnsAll()
    {
        var permissions = _service.BuildPermissions(["r1", "r2"], AllowedActions.Read);

        Assert.Equal(2, permissions.Count);
        Assert.All(permissions, p => Assert.Equal(AllowedActions.Read, p.AllowedActions));
    }

    [Fact]
    public void BuildPermissions_SomeResourcesInvalid_FiltersOut()
    {
        var permissions = _service.BuildPermissions(["r1", "nonexistent", "r2"], AllowedActions.Write);

        Assert.Equal(2, permissions.Count);
        Assert.Contains(permissions, p => p.ResourceId == "r1");
        Assert.Contains(permissions, p => p.ResourceId == "r2");
    }

    [Fact]
    public void BuildPermissions_AllResourcesInvalid_ReturnsEmpty()
    {
        var permissions = _service.BuildPermissions(["gone1", "gone2"], AllowedActions.Read);

        Assert.Empty(permissions);
    }

    [Fact]
    public void BuildPermissions_EmptyResourceIds_ReturnsEmpty()
    {
        var permissions = _service.BuildPermissions([], AllowedActions.Read);

        Assert.Empty(permissions);
    }

    [Fact]
    public void GetAvailableResources_ReturnsResourcesForMasterKey()
    {
        _vault.AddResource(new Resource { Id = "r3", MasterKeyId = "other", Name = "Other" });

        var resources = _service.GetAvailableResources("mk1");

        Assert.Equal(2, resources.Count);
        Assert.All(resources, r => Assert.Equal("mk1", r.MasterKeyId));
    }
}
