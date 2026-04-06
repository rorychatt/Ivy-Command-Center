using Ivy.CommandCenter.Authorization;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;
using Xunit;

namespace Ivy.CommandCenter.Tests;

public class PolicyEvaluatorTests
{
    private readonly RoleService _roleService = new();
    private readonly PolicyStore _policyStore = new();
    private readonly PolicyEvaluator _sut;

    public PolicyEvaluatorTests()
    {
        _sut = new PolicyEvaluator(_roleService, _policyStore);
    }

    [Fact]
    public async Task Evaluate_WithMatchingPermission_ReturnsGrant()
    {
        await _roleService.CreateRole(new Role
        {
            Name = "Admin",
            Permissions = [new Permission("Project", "Admin", "*")]
        });
        await _policyStore.SetPolicy(new AccessPolicy { UserId = "admin", RoleNames = ["Admin"] });

        var result = await _sut.Evaluate(new AccessRequest("admin", "Project", "Admin", "Ivy-Framework"));

        Assert.True(result.Allowed);
        Assert.Contains("Granted via role 'Admin'", result.Reason);
    }

    [Fact]
    public async Task Evaluate_WithNoPolicy_ReturnsDenyWithReason()
    {
        var result = await _sut.Evaluate(new AccessRequest("nobody", "Database", "Read"));

        Assert.False(result.Allowed);
        Assert.Contains("No policy found", result.Reason);
    }

    [Fact]
    public async Task Evaluate_WithEmptyRoles_ReturnsDeny()
    {
        await _policyStore.SetPolicy(new AccessPolicy { UserId = "empty", RoleNames = [] });

        var result = await _sut.Evaluate(new AccessRequest("empty", "Database", "Read"));

        Assert.False(result.Allowed);
        Assert.Contains("no roles assigned", result.Reason);
    }

    [Fact]
    public async Task Evaluate_WithNonExistentRole_ReturnsDeny()
    {
        await _policyStore.SetPolicy(new AccessPolicy { UserId = "ghost", RoleNames = ["NonExistent"] });

        var result = await _sut.Evaluate(new AccessRequest("ghost", "Database", "Read"));

        Assert.False(result.Allowed);
        Assert.Contains("No matching permission", result.Reason);
    }

    [Fact]
    public async Task Evaluate_ChecksMultipleRoles_GrantsOnFirstMatch()
    {
        await _roleService.CreateRole(new Role
        {
            Name = "ReadOnly",
            Permissions = [new Permission("Database", "Read", "production")]
        });
        await _roleService.CreateRole(new Role
        {
            Name = "AppDev",
            Permissions = [new Permission("App", "Develop", "*")]
        });
        await _policyStore.SetPolicy(new AccessPolicy
        {
            UserId = "dev1",
            RoleNames = ["ReadOnly", "AppDev"]
        });

        var result = await _sut.Evaluate(new AccessRequest("dev1", "App", "Develop", "MyApp"));

        Assert.True(result.Allowed);
        Assert.Contains("AppDev", result.Reason);
    }
}
