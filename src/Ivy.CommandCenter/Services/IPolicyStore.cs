using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Services;

public interface IPolicyStore
{
    Task<AccessPolicy?> GetPolicyForUser(string userId);
    Task SetPolicy(AccessPolicy policy);
    Task RemovePolicy(string userId);
}
