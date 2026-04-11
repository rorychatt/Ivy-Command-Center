using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Services;

public interface IUserService
{
    User CreateUser(string username, string? displayName, string? email, List<string> roleNames, string? password = null);
    void SetPassword(string userId, string password, User? user = null, bool bypassPolicy = false);
    PasswordValidationResult ValidatePassword(string password);
    bool VerifyPassword(string username, string password);
    void AssignRole(string userId, string roleName, User? user = null);
    void RemoveRole(string userId, string roleName, User? user = null);
    Dictionary<string, AllowedActions> GetEffectivePermissions(string userId);
    bool CheckAccess(string userId, string resourceId, AllowedActions action);
    void DeactivateUser(string userId, User? user = null);
    void ReactivateUser(string userId, User? user = null);
    void DeleteUser(string userId, User? user = null);
    void ChangeOwnPassword(string username, string currentPassword, string newPassword);
    bool IsDefaultPassword(string userId);
}
