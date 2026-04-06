using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Services;

public interface IPermissionService
{
    Task<IReadOnlyList<Permission>> GetPermissionsForUser(string userId);
    Task<bool> HasPermission(string userId, string resource, string action, string? scope = null);
}
