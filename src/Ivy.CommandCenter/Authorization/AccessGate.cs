using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Authorization;

/// <summary>
/// Central entry point for access checks. Other Ivy services call this to verify permissions.
/// </summary>
public class AccessGate
{
    private readonly PolicyEvaluator _evaluator;

    public AccessGate(PolicyEvaluator evaluator)
    {
        _evaluator = evaluator;
    }

    public async Task<bool> CanAccess(string userId, string resource, string action, string? scope = null)
    {
        var result = await Evaluate(new AccessRequest(userId, resource, action, scope));
        return result.Allowed;
    }

    public Task<AccessResult> Evaluate(AccessRequest request)
    {
        return _evaluator.Evaluate(request);
    }
}
