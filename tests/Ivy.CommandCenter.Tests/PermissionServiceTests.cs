using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;
using Xunit;

namespace Ivy.CommandCenter.Tests;

public class PermissionServiceTests
{
    private readonly RoleService _roleService = new();
    private readonly PolicyStore _policyStore = new();
    private readonly PermissionService _sut;

    public PermissionServiceTests()
    {
        _sut = new PermissionService(_roleService, _policyStore);
    }

    [Fact]
    public async Task HasPermission_WithMatchingRole_ReturnsTrue()
    {
        await _roleService.CreateRole(new Role
        {
            Name = "DbReader",
            Permissions = [new Permission("Database", "Read", "production")]
        });
        await _policyStore.SetPolicy(new AccessPolicy { UserId = "user1", RoleNames = ["DbReader"] });

        var result = await _sut.HasPermission("user1", "Database", "Read", "production");

        Assert.True(result);
    }

    [Fact]
    public async Task HasPermission_WithWildcardScope_MatchesAnyScope()
    {
        await _roleService.CreateRole(new Role
        {
            Name = "Admin",
            Permissions = [new Permission("Database", "Read", "*")]
        });
        await _policyStore.SetPolicy(new AccessPolicy { UserId = "admin1", RoleNames = ["Admin"] });

        Assert.True(await _sut.HasPermission("admin1", "Database", "Read", "production"));
        Assert.True(await _sut.HasPermission("admin1", "Database", "Read", "staging"));
        Assert.True(await _sut.HasPermission("admin1", "Database", "Read", "any-scope"));
    }

    [Fact]
    public async Task HasPermission_WithNoPolicy_ReturnsFalse()
    {
        var result = await _sut.HasPermission("unknown-user", "Database", "Read");

        Assert.False(result);
    }

    [Fact]
    public async Task HasPermission_WithWrongAction_ReturnsFalse()
    {
        await _roleService.CreateRole(new Role
        {
            Name = "Reader",
            Permissions = [new Permission("Database", "Read", "production")]
        });
        await _policyStore.SetPolicy(new AccessPolicy { UserId = "user2", RoleNames = ["Reader"] });

        var result = await _sut.HasPermission("user2", "Database", "Write", "production");

        Assert.False(result);
    }

    [Fact]
    public async Task HasPermission_WithWrongScope_ReturnsFalse()
    {
        await _roleService.CreateRole(new Role
        {
            Name = "ProdReader",
            Permissions = [new Permission("Database", "Read", "production")]
        });
        await _policyStore.SetPolicy(new AccessPolicy { UserId = "user3", RoleNames = ["ProdReader"] });

        var result = await _sut.HasPermission("user3", "Database", "Read", "staging");

        Assert.False(result);
    }

    [Fact]
    public async Task GetPermissionsForUser_AggregatesFromMultipleRoles()
    {
        await _roleService.CreateRole(new Role
        {
            Name = "Reader",
            Permissions = [new Permission("Database", "Read", "production")]
        });
        await _roleService.CreateRole(new Role
        {
            Name = "Developer",
            Permissions = [new Permission("App", "Develop", "*")]
        });
        await _policyStore.SetPolicy(new AccessPolicy
        {
            UserId = "user4",
            RoleNames = ["Reader", "Developer"]
        });

        var permissions = await _sut.GetPermissionsForUser("user4");

        Assert.Equal(2, permissions.Count);
    }

    [Fact]
    public async Task HasPermission_CaseInsensitive()
    {
        await _roleService.CreateRole(new Role
        {
            Name = "Reader",
            Permissions = [new Permission("Database", "Read", "production")]
        });
        await _policyStore.SetPolicy(new AccessPolicy { UserId = "user5", RoleNames = ["Reader"] });

        Assert.True(await _sut.HasPermission("user5", "database", "read", "Production"));
    }
}
