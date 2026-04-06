using System.Collections.Concurrent;
using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Services;

public class PolicyStore : IPolicyStore
{
    private readonly ConcurrentDictionary<string, AccessPolicy> _policies = new(StringComparer.OrdinalIgnoreCase);

    public Task<AccessPolicy?> GetPolicyForUser(string userId)
    {
        _policies.TryGetValue(userId, out var policy);
        return Task.FromResult(policy);
    }

    public Task SetPolicy(AccessPolicy policy)
    {
        _policies[policy.UserId] = policy;
        return Task.CompletedTask;
    }

    public Task RemovePolicy(string userId)
    {
        _policies.TryRemove(userId, out _);
        return Task.CompletedTask;
    }
}
