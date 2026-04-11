using IvyCommandCenter.Models;

namespace IvyCommandCenter.Services;

public interface IUserService
{
    User CreateUser(string username, string? displayName, string? email, List<string> roleNames);
    void AssignRole(string userId, string roleName);
    void RemoveRole(string userId, string roleName);
    Dictionary<string, AllowedActions> GetEffectivePermissions(string userId);
    bool CheckAccess(string userId, string resourceId, AllowedActions action);
    void DeactivateUser(string userId);
    void ReactivateUser(string userId);
    void DeleteUser(string userId);
}
