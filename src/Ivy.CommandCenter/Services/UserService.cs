using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Services;

public class UserService(IKeyVaultService vault) : IUserService
{
    public User CreateUser(string username, string? displayName, string? email, List<string> roleNames)
    {
        if (vault.GetUsers().Any(u => u.Username.Equals(username, StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException($"Username '{username}' is already taken.");

        foreach (var roleName in roleNames)
        {
            if (vault.GetRoleByName(roleName) is null)
                throw new ArgumentException($"Role '{roleName}' does not exist.");
        }

        var user = new User
        {
            Username = username,
            DisplayName = displayName,
            Email = email,
            RoleNames = roleNames
        };

        vault.AddUser(user);
        return user;
    }

    public void AssignRole(string userId, string roleName)
    {
        var user = vault.GetUser(userId)
            ?? throw new ArgumentException($"User '{userId}' not found.");

        if (vault.GetRoleByName(roleName) is null)
            throw new ArgumentException($"Role '{roleName}' does not exist.");

        if (!user.RoleNames.Contains(roleName))
        {
            user.RoleNames.Add(roleName);
            vault.UpdateUser(user);
        }
    }

    public void RemoveRole(string userId, string roleName)
    {
        var user = vault.GetUser(userId)
            ?? throw new ArgumentException($"User '{userId}' not found.");

        if (user.RoleNames.Remove(roleName))
        {
            vault.UpdateUser(user);
        }
    }

    public Dictionary<string, AllowedActions> GetEffectivePermissions(string userId)
    {
        var user = vault.GetUser(userId)
            ?? throw new ArgumentException($"User '{userId}' not found.");

        var result = new Dictionary<string, AllowedActions>();

        foreach (var roleName in user.RoleNames)
        {
            var role = vault.GetRoleByName(roleName);
            if (role is null) continue;

            foreach (var perm in role.Permissions)
            {
                if (result.TryGetValue(perm.ResourceId, out var existing))
                    result[perm.ResourceId] = existing | perm.Actions;
                else
                    result[perm.ResourceId] = perm.Actions;
            }
        }

        return result;
    }

    public bool CheckAccess(string userId, string resourceId, AllowedActions action)
    {
        var user = vault.GetUser(userId);
        if (user is null || !user.IsActive)
            return false;

        var permissions = GetEffectivePermissions(userId);

        // Check wildcard permissions
        if (permissions.TryGetValue("*", out var wildcardActions) && (wildcardActions & action) == action)
            return true;

        // Check specific resource permissions
        if (permissions.TryGetValue(resourceId, out var resourceActions) && (resourceActions & action) == action)
            return true;

        return false;
    }

    public void DeactivateUser(string userId, User? user = null)
    {
        user ??= vault.GetUser(userId)
            ?? throw new ArgumentException($"User '{userId}' not found.");

        user.IsActive = false;
        vault.UpdateUser(user);

        // Revoke all scoped keys created by this user
        var scopedKeys = vault.GetScopedKeys()
            .Where(k => k.CreatedByUserId == userId && !k.IsRevoked);
        foreach (var key in scopedKeys)
        {
            vault.RevokeScopedKey(key.Id);
        }
    }

    public void ReactivateUser(string userId, User? user = null)
    {
        user ??= vault.GetUser(userId)
            ?? throw new ArgumentException($"User '{userId}' not found.");

        user.IsActive = true;
        vault.UpdateUser(user);
    }

    public void DeleteUser(string userId)
    {
        var user = vault.GetUser(userId)
            ?? throw new ArgumentException($"User '{userId}' not found.");

        // Prevent deleting the last user with Admin role
        if (user.RoleNames.Contains("Admin"))
        {
            var adminCount = vault.GetUsers().Count(u => u.RoleNames.Contains("Admin") && u.Id != userId);
            if (adminCount == 0)
                throw new InvalidOperationException("Cannot delete the last user with Admin role.");
        }

        vault.DeleteUser(userId);
    }
}
