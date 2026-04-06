using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;

namespace Ivy.CommandCenter.Authorization;

/// <summary>
/// Evaluates access policies against requests. Returns detailed results.
/// </summary>
public class PolicyEvaluator
{
    private readonly IRoleService _roleService;
    private readonly IPolicyStore _policyStore;

    public PolicyEvaluator(IRoleService roleService, IPolicyStore policyStore)
    {
        _roleService = roleService;
        _policyStore = policyStore;
    }

    public async Task<AccessResult> Evaluate(AccessRequest request)
    {
        var policy = await _policyStore.GetPolicyForUser(request.UserId);
        if (policy is null)
            return AccessResult.Deny($"No policy found for user '{request.UserId}'.");

        if (policy.RoleNames.Count == 0)
            return AccessResult.Deny($"User '{request.UserId}' has no roles assigned.");

        foreach (var roleName in policy.RoleNames)
        {
            var role = await _roleService.GetRole(roleName);
            if (role is null)
                continue;

            if (role.HasPermission(request.Resource, request.Action, request.Scope))
            {
                return AccessResult.Grant(
                    $"Granted via role '{roleName}' — " +
                    $"{request.Resource}:{request.Action}" +
                    (request.Scope is not null ? $":{request.Scope}" : ""));
            }
        }

        return AccessResult.Deny(
            $"No matching permission for {request.Resource}:{request.Action}" +
            (request.Scope is not null ? $":{request.Scope}" : "") +
            $" in roles [{string.Join(", ", policy.RoleNames)}].");
    }
}
