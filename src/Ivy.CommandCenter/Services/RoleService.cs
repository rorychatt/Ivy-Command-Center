using System.Collections.Concurrent;
using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Services;

public class RoleService : IRoleService
{
    private readonly ConcurrentDictionary<string, Role> _roles = new(StringComparer.OrdinalIgnoreCase);

    public Task<Role?> GetRole(string name)
    {
        _roles.TryGetValue(name, out var role);
        return Task.FromResult(role);
    }

    public Task<IReadOnlyList<Role>> GetAllRoles()
    {
        IReadOnlyList<Role> roles = _roles.Values.ToList();
        return Task.FromResult(roles);
    }

    public Task CreateRole(Role role)
    {
        _roles[role.Name] = role;
        return Task.CompletedTask;
    }

    public Task DeleteRole(string name)
    {
        _roles.TryRemove(name, out _);
        return Task.CompletedTask;
    }
}
