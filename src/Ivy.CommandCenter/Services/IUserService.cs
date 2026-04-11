using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Services;

public interface IUserService
{
    User CreateUser(string username, string? displayName, string? email, List<string> roleNames);
    void AssignRole(string userId, string roleName);
    void RemoveRole(string userId, string roleName);
    Dictionary<string, AllowedActions> GetEffectivePermissions(string userId);
    bool CheckAccess(string userId, string resourceId, AllowedActions action);
    void DeactivateUser(string userId, User? user = null);
    void ReactivateUser(string userId, User? user = null);
    void DeleteUser(string userId);
}
