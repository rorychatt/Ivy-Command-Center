using System.Security.Cryptography;
using System.Text;
using Isopoh.Cryptography.Argon2;
using Ivy.CommandCenter.Models;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Ivy.CommandCenter.Services;

public class UserService(IKeyVaultService vault, IConfiguration configuration, IUserCacheInvalidator cacheInvalidator, IOptions<PasswordPolicyOptions> passwordPolicyOptions, ILogger<UserService>? logger = null) : IUserService
{
    private readonly byte[]? _hashSecret = configuration["BasicAuth:HashSecret"] is { } secret
        ? Convert.FromBase64String(secret)
        : null;

    private readonly PasswordPolicyOptions _passwordPolicy = passwordPolicyOptions.Value;

    public User CreateUser(string username, string? displayName, string? email, List<string> roleNames, string? password = null)
    {
        if (vault.GetUserByUsername(username) is not null)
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

        if (password is not null)
        {
            var validation = ValidatePassword(password);
            if (!validation.IsValid)
                throw new ArgumentException($"Password does not meet policy requirements: {string.Join("; ", validation.Errors)}");
            user.PasswordHash = HashPassword(password);
            user.PasswordChangedAt = DateTime.UtcNow;
        }

        vault.AddUser(user);
        return user;
    }

    public void SetPassword(string userId, string password, User? user = null, bool bypassPolicy = false)
    {
        user ??= vault.GetUser(userId)
            ?? throw new ArgumentException($"User '{userId}' not found.");

        if (!bypassPolicy)
        {
            var validation = ValidatePassword(password);
            if (!validation.IsValid)
                throw new ArgumentException($"Password does not meet policy requirements: {string.Join("; ", validation.Errors)}");
        }

        user.PasswordHash = HashPassword(password);
        user.PasswordChangedAt = DateTime.UtcNow;
        vault.UpdateUser(user);
    }

    public PasswordValidationResult ValidatePassword(string password)
    {
        var errors = new List<string>();

        if (password.Length < _passwordPolicy.MinLength)
            errors.Add($"Password must be at least {_passwordPolicy.MinLength} characters long.");

        if (_passwordPolicy.RequireUppercase && !password.Any(char.IsUpper))
            errors.Add("Password must contain at least one uppercase letter.");

        if (_passwordPolicy.RequireLowercase && !password.Any(char.IsLower))
            errors.Add("Password must contain at least one lowercase letter.");

        if (_passwordPolicy.RequireDigit && !password.Any(char.IsDigit))
            errors.Add("Password must contain at least one digit.");

        if (_passwordPolicy.RequireSpecialChar && password.All(c => char.IsLetterOrDigit(c)))
            errors.Add("Password must contain at least one special character.");

        if (_passwordPolicy.DisallowedPasswords.Any(d => d.Equals(password, StringComparison.OrdinalIgnoreCase)))
            errors.Add("This password is not allowed.");

        return new PasswordValidationResult(errors.Count == 0, errors);
    }

    public bool VerifyPassword(string username, string password)
    {
        var user = vault.GetUserByUsername(username);

        if (user is null || !user.IsActive || string.IsNullOrEmpty(user.PasswordHash))
            return false;

        return Argon2.Verify(user.PasswordHash, new Argon2Config
        {
            Password = Encoding.UTF8.GetBytes(password),
            Secret = _hashSecret ?? [],
        });
    }

    public void ChangeOwnPassword(string username, string currentPassword, string newPassword)
    {
        if (!VerifyPassword(username, currentPassword))
            throw new ArgumentException("Current password is incorrect.");

        var user = vault.GetUsers()
            .FirstOrDefault(u => u.Username.Equals(username, StringComparison.OrdinalIgnoreCase))
            ?? throw new ArgumentException($"User '{username}' not found.");

        user.PasswordHash = HashPassword(newPassword);
        user.PasswordChangedAt = DateTime.UtcNow;
        vault.UpdateUser(user);
    }

    private string HashPassword(string password)
    {
        var config = new Argon2Config
        {
            Password = Encoding.UTF8.GetBytes(password),
            Secret = _hashSecret ?? [],
            Type = Argon2Type.DataIndependentAddressing,
            MemoryCost = 65536,
            TimeCost = 3,
            Lanes = 4,
            HashLength = 32,
            Salt = RandomNumberGenerator.GetBytes(16),
        };
        using var argon2 = new Argon2(config);
        using var hash = argon2.Hash();
        return config.EncodeString(hash.Buffer);
    }

    public void AssignRole(string userId, string roleName, User? user = null)
    {
        user ??= vault.GetUser(userId)
            ?? throw new ArgumentException($"User '{userId}' not found.");

        if (vault.GetRoleByName(roleName) is null)
            throw new ArgumentException($"Role '{roleName}' does not exist.");

        if (!user.RoleNames.Contains(roleName))
        {
            user.RoleNames.Add(roleName);
            vault.UpdateUser(user);
            cacheInvalidator.InvalidateUserCache(userId);
        }
    }

    public void RemoveRole(string userId, string roleName, User? user = null)
    {
        user ??= vault.GetUser(userId)
            ?? throw new ArgumentException($"User '{userId}' not found.");

        if (user.RoleNames.Remove(roleName))
        {
            vault.UpdateUser(user);
            cacheInvalidator.InvalidateUserCache(userId);
        }
        else
        {
            logger?.LogDebug("RemoveRole no-op: user '{UserId}' does not have role '{RoleName}'", userId, roleName);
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

        cacheInvalidator.InvalidateUserCache(userId);
    }

    public void ReactivateUser(string userId, User? user = null)
    {
        user ??= vault.GetUser(userId)
            ?? throw new ArgumentException($"User '{userId}' not found.");

        user.IsActive = true;
        vault.UpdateUser(user);
        cacheInvalidator.InvalidateUserCache(userId);
    }

    public bool IsDefaultPassword(string userId)
    {
        var user = vault.GetUser(userId)
            ?? throw new ArgumentException($"User '{userId}' not found.");

        if (string.IsNullOrEmpty(user.PasswordHash))
            return false;

        return Argon2.Verify(user.PasswordHash, new Argon2Config
        {
            Password = Encoding.UTF8.GetBytes("admin"),
            Secret = _hashSecret ?? [],
        });
    }

    public void DeleteUser(string userId, User? user = null)
    {
        user ??= vault.GetUser(userId)
            ?? throw new ArgumentException($"User '{userId}' not found.");

        // Prevent deleting the last user with Admin role
        if (user.RoleNames.Contains("Admin"))
        {
            var adminCount = vault.GetUsers().Count(u => u.RoleNames.Contains("Admin") && u.Id != userId);
            if (adminCount == 0)
                throw new InvalidOperationException("Cannot delete the last user with Admin role.");
        }

        vault.DeleteUser(userId);
        cacheInvalidator.InvalidateUserCache(userId);
    }
}
