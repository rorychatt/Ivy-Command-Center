using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Services;

public interface IRoleService
{
    Task<Role?> GetRole(string name);
    Task<IReadOnlyList<Role>> GetAllRoles();
    Task CreateRole(Role role);
    Task DeleteRole(string name);
}
