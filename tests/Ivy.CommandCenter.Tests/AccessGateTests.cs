using Ivy.CommandCenter.Authorization;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;
using Xunit;

namespace Ivy.CommandCenter.Tests;

public class AccessGateTests
{
    private readonly RoleService _roleService = new();
    private readonly PolicyStore _policyStore = new();
    private readonly AccessGate _sut;

    public AccessGateTests()
    {
        var evaluator = new PolicyEvaluator(_roleService, _policyStore);
        _sut = new AccessGate(evaluator);
    }

    [Fact]
    public async Task CanAccess_FullPipeline_GrantsAccess()
    {
        await _roleService.CreateRole(new Role
        {
            Name = "ProjectAdmin",
            Permissions =
            [
                new Permission("Project", "Execute", "Ivy-Framework"),
                new Permission("Project", "Admin", "Ivy-Framework"),
                new Permission("Database", "Read", "*"),
                new Permission("Database", "Write", "staging")
            ]
        });
        await _policyStore.SetPolicy(new AccessPolicy
        {
            UserId = "lead",
            RoleNames = ["ProjectAdmin"]
        });

        Assert.True(await _sut.CanAccess("lead", "Project", "Execute", "Ivy-Framework"));
        Assert.True(await _sut.CanAccess("lead", "Database", "Read", "production"));
        Assert.True(await _sut.CanAccess("lead", "Database", "Write", "staging"));
        Assert.False(await _sut.CanAccess("lead", "Database", "Write", "production"));
        Assert.False(await _sut.CanAccess("lead", "App", "Deploy", "anything"));
    }

    [Fact]
    public async Task Evaluate_ReturnsDetailedResult()
    {
        await _roleService.CreateRole(new Role
        {
            Name = "Reader",
            Permissions = [new Permission("Database", "Read", "production")]
        });
        await _policyStore.SetPolicy(new AccessPolicy { UserId = "reader1", RoleNames = ["Reader"] });

        var granted = await _sut.Evaluate(new AccessRequest("reader1", "Database", "Read", "production"));
        Assert.True(granted.Allowed);
        Assert.Contains("Granted", granted.Reason);

        var denied = await _sut.Evaluate(new AccessRequest("reader1", "Database", "Write", "production"));
        Assert.False(denied.Allowed);
        Assert.Contains("No matching permission", denied.Reason);
    }

    [Fact]
    public async Task CanAccess_UnknownUser_ReturnsFalse()
    {
        Assert.False(await _sut.CanAccess("nobody", "Database", "Read"));
    }

    [Fact]
    public async Task CanAccess_MultipleRoles_CombinesPermissions()
    {
        await _roleService.CreateRole(new Role
        {
            Name = "DbAccess",
            Permissions = [new Permission("Database", "Read", "*")]
        });
        await _roleService.CreateRole(new Role
        {
            Name = "AppAccess",
            Permissions = [new Permission("App", "Develop", "*")]
        });
        await _policyStore.SetPolicy(new AccessPolicy
        {
            UserId = "fulldev",
            RoleNames = ["DbAccess", "AppAccess"]
        });

        Assert.True(await _sut.CanAccess("fulldev", "Database", "Read", "production"));
        Assert.True(await _sut.CanAccess("fulldev", "App", "Develop", "SomeApp"));
        Assert.False(await _sut.CanAccess("fulldev", "Project", "Admin", "anything"));
    }
}
