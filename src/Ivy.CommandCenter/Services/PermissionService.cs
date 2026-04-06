using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Services;

public class PermissionService : IPermissionService
{
    private readonly IRoleService _roleService;
    private readonly IPolicyStore _policyStore;

    public PermissionService(IRoleService roleService, IPolicyStore policyStore)
    {
        _roleService = roleService;
        _policyStore = policyStore;
    }

    public async Task<IReadOnlyList<Permission>> GetPermissionsForUser(string userId)
    {
        var policy = await _policyStore.GetPolicyForUser(userId);
        if (policy is null)
            return [];

        var permissions = new List<Permission>();
        foreach (var roleName in policy.RoleNames)
        {
            var role = await _roleService.GetRole(roleName);
            if (role is not null)
                permissions.AddRange(role.Permissions);
        }

        return permissions;
    }

    public async Task<bool> HasPermission(string userId, string resource, string action, string? scope = null)
    {
        var permissions = await GetPermissionsForUser(userId);
        return permissions.Any(p => p.Matches(resource, action, scope));
    }
}
