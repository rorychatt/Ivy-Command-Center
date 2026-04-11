using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace Ivy.CommandCenter.Tests;

public class UserServiceTests : IDisposable
{
    private readonly string _tempDir;
    private readonly KeyVaultService _vault;
    private readonly UserService _userService;

    public UserServiceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"icc-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        var encryption = new EncryptionService(RandomNumberGenerator.GetBytes(32));
        var vaultPath = Path.Combine(_tempDir, "vault.json");
        var store = new JsonFileVaultStore(encryption, NullLogger<JsonFileVaultStore>.Instance, _tempDir, vaultPath);
        _vault = new KeyVaultService(store, encryption);
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["BasicAuth:HashSecret"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
            })
            .Build();
        var scopedKeyService = new ScopedKeyService(_vault, null!, config);
        var policyOptions = Options.Create(new PasswordPolicyOptions());
        _userService = new UserService(_vault, config, scopedKeyService, policyOptions, NullLogger<UserService>.Instance);
    }

    private static UserService CreateServiceWithPolicy(KeyVaultService vault, PasswordPolicyOptions policy)
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["BasicAuth:HashSecret"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
            })
            .Build();
        var scopedKeyService = new ScopedKeyService(vault, null!, config);
        return new UserService(vault, config, scopedKeyService, Options.Create(policy));
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, true);
    }

    [Fact]
    public void CreateUser_ValidInput_AddsUser()
    {
        // Admin role is seeded by default
        var user = _userService.CreateUser("testuser", "Test User", "test@example.com", ["Admin"]);

        Assert.Equal("testuser", user.Username);
        Assert.Equal("Test User", user.DisplayName);
        Assert.Equal("test@example.com", user.Email);
        Assert.Contains("Admin", user.RoleNames);
        Assert.True(user.IsActive);
        // Seeded admin + new user = 2
        Assert.Equal(2, _vault.GetUsers().Count);
    }

    [Fact]
    public void CreateUser_DuplicateUsername_Throws()
    {
        // "admin" is seeded by default
        var ex = Assert.Throws<ArgumentException>(() =>
            _userService.CreateUser("admin", "Another Admin", null, ["Admin"]));

        Assert.Contains("already taken", ex.Message);
    }

    [Fact]
    public void CreateUser_InvalidRole_Throws()
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            _userService.CreateUser("testuser", null, null, ["NonExistentRole"]));

        Assert.Contains("does not exist", ex.Message);
    }

    [Fact]
    public void AssignRole_ValidRole_AddsToUser()
    {
        // Create a second role
        _vault.AddRole(new Role { Name = "Reader", Description = "Read-only access" });

        var seededAdmin = _vault.GetUserByUsername("admin")!;
        _userService.AssignRole(seededAdmin.Id, "Reader");

        var updated = _vault.GetUser(seededAdmin.Id)!;
        Assert.Contains("Admin", updated.RoleNames);
        Assert.Contains("Reader", updated.RoleNames);
    }

    [Fact]
    public void RemoveRole_ExistingRole_RemovesFromUser()
    {
        _vault.AddRole(new Role { Name = "Reader" });
        var user = _userService.CreateUser("testuser", null, null, ["Admin", "Reader"]);

        _userService.RemoveRole(user.Id, "Reader");

        var updated = _vault.GetUser(user.Id)!;
        Assert.DoesNotContain("Reader", updated.RoleNames);
        Assert.Contains("Admin", updated.RoleNames);
    }

    [Fact]
    public void GetEffectivePermissions_MultipleRoles_UnionsActions()
    {
        _vault.AddRole(new Role
        {
            Name = "Writer",
            Permissions = [new RolePermission { ResourceId = "res1", Actions = AllowedActions.Write }]
        });
        _vault.AddRole(new Role
        {
            Name = "Reader",
            Permissions = [new RolePermission { ResourceId = "res1", Actions = AllowedActions.Read }]
        });

        var user = _userService.CreateUser("testuser", null, null, ["Writer", "Reader"]);
        var perms = _userService.GetEffectivePermissions(user.Id);

        Assert.True(perms.ContainsKey("res1"));
        Assert.Equal(AllowedActions.Read | AllowedActions.Write, perms["res1"]);
    }

    [Fact]
    public void CheckAccess_ActiveUserWithPermission_ReturnsTrue()
    {
        // Seeded admin has Admin role with wildcard "*" => AllowedActions.All
        var admin = _vault.GetUserByUsername("admin")!;

        Assert.True(_userService.CheckAccess(admin.Id, "any-resource", AllowedActions.Read));
        Assert.True(_userService.CheckAccess(admin.Id, "any-resource", AllowedActions.Write));
    }

    [Fact]
    public void CheckAccess_InactiveUser_ReturnsFalse()
    {
        var user = _userService.CreateUser("inactive", null, null, ["Admin"]);
        user.IsActive = false;
        _vault.UpdateUser(user);

        Assert.False(_userService.CheckAccess(user.Id, "any-resource", AllowedActions.Read));
    }

    [Fact]
    public void CheckAccess_NoMatchingPermission_ReturnsFalse()
    {
        _vault.AddRole(new Role
        {
            Name = "ReadOnly",
            Permissions = [new RolePermission { ResourceId = "res1", Actions = AllowedActions.Read }]
        });

        var user = _userService.CreateUser("limited", null, null, ["ReadOnly"]);

        Assert.False(_userService.CheckAccess(user.Id, "res1", AllowedActions.Delete));
        Assert.False(_userService.CheckAccess(user.Id, "res2", AllowedActions.Read));
    }

    [Fact]
    public void DeleteRole_CascadeRemovesFromUsers()
    {
        _vault.AddRole(new Role { Name = "TempRole" });
        var user = _userService.CreateUser("testuser", null, null, ["Admin", "TempRole"]);

        var tempRole = _vault.GetRoleByName("TempRole")!;
        _vault.DeleteRole(tempRole.Id);

        var updated = _vault.GetUser(user.Id)!;
        Assert.DoesNotContain("TempRole", updated.RoleNames);
        Assert.Contains("Admin", updated.RoleNames);
    }

    [Fact]
    public void DeleteUser_LastAdmin_Throws()
    {
        // Only seeded admin exists with Admin role
        var admin = _vault.GetUserByUsername("admin")!;

        var ex = Assert.Throws<InvalidOperationException>(() =>
            _userService.DeleteUser(admin.Id));

        Assert.Contains("last user with Admin role", ex.Message);
    }

    [Fact]
    public void DeleteUser_WithUserParameter_SkipsLookup()
    {
        var user = _userService.CreateUser("deletetest", null, null, ["Admin"]);

        // Delete using the pre-fetched user object
        _userService.DeleteUser(user.Id, user);

        // Verify user is actually deleted
        var remaining = _vault.GetUsers().Where(u => u.Id == user.Id);
        Assert.Empty(remaining);
    }

    [Fact]
    public void DeactivateUser_RevokesCreatedScopedKeys()
    {
        var user = _userService.CreateUser("testuser", null, null, ["Admin"]);

        var masterKey = new MasterKey { Name = "TestKey", Provider = "Test", Value = "val" };
        _vault.AddMasterKey(masterKey);

        var key1 = new ScopedKey
        {
            MasterKeyId = masterKey.Id,
            Label = "Key1",
            CreatedByUserId = user.Id,
            Permissions = [new Permission { ResourceId = "res1", AllowedActions = AllowedActions.Read }]
        };
        var key2 = new ScopedKey
        {
            MasterKeyId = masterKey.Id,
            Label = "Key2",
            CreatedByUserId = user.Id,
            Permissions = [new Permission { ResourceId = "res2", AllowedActions = AllowedActions.Write }]
        };
        _vault.AddScopedKey(key1);
        _vault.AddScopedKey(key2);

        _userService.DeactivateUser(user.Id);

        var updatedKey1 = _vault.GetScopedKey(key1.Id)!;
        var updatedKey2 = _vault.GetScopedKey(key2.Id)!;
        Assert.True(updatedKey1.IsRevoked);
        Assert.True(updatedKey2.IsRevoked);
    }

    [Fact]
    public void DeactivateUser_DoesNotRevokeOtherUsersKeys()
    {
        var user1 = _userService.CreateUser("user1", null, null, ["Admin"]);
        var user2 = _userService.CreateUser("user2", null, null, ["Admin"]);

        var masterKey = new MasterKey { Name = "TestKey", Provider = "Test", Value = "val" };
        _vault.AddMasterKey(masterKey);

        var key1 = new ScopedKey
        {
            MasterKeyId = masterKey.Id,
            Label = "User1Key",
            CreatedByUserId = user1.Id,
            Permissions = [new Permission { ResourceId = "res1", AllowedActions = AllowedActions.Read }]
        };
        var key2 = new ScopedKey
        {
            MasterKeyId = masterKey.Id,
            Label = "User2Key",
            CreatedByUserId = user2.Id,
            Permissions = [new Permission { ResourceId = "res1", AllowedActions = AllowedActions.Read }]
        };
        _vault.AddScopedKey(key1);
        _vault.AddScopedKey(key2);

        _userService.DeactivateUser(user1.Id);

        var updatedKey1 = _vault.GetScopedKey(key1.Id)!;
        var updatedKey2 = _vault.GetScopedKey(key2.Id)!;
        Assert.True(updatedKey1.IsRevoked);
        Assert.False(updatedKey2.IsRevoked);
    }

    [Fact]
    public void DeactivateUser_SetsIsActiveFalse()
    {
        var user = _userService.CreateUser("testuser", null, null, ["Admin"]);

        _userService.DeactivateUser(user.Id);

        var updated = _vault.GetUser(user.Id)!;
        Assert.False(updated.IsActive);
    }

    [Fact]
    public void ReactivateUser_DoesNotUnrevokeKeys()
    {
        var user = _userService.CreateUser("testuser", null, null, ["Admin"]);

        var masterKey = new MasterKey { Name = "TestKey", Provider = "Test", Value = "val" };
        _vault.AddMasterKey(masterKey);

        var key = new ScopedKey
        {
            MasterKeyId = masterKey.Id,
            Label = "Key1",
            CreatedByUserId = user.Id,
            Permissions = [new Permission { ResourceId = "res1", AllowedActions = AllowedActions.Read }]
        };
        _vault.AddScopedKey(key);

        _userService.DeactivateUser(user.Id);
        _userService.ReactivateUser(user.Id);

        var updated = _vault.GetUser(user.Id)!;
        Assert.True(updated.IsActive);

        var updatedKey = _vault.GetScopedKey(key.Id)!;
        Assert.True(updatedKey.IsRevoked);
    }

    [Fact]
    public void DeactivateUser_NonExistentUser_Throws()
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            _userService.DeactivateUser("nonexistent-id"));

        Assert.Contains("not found", ex.Message);
    }

    [Fact]
    public void SetPassword_StoresArgon2Hash()
    {
        var user = _userService.CreateUser("testuser", null, null, ["Admin"]);
        _userService.SetPassword(user.Id, "password123");

        var stored = _vault.GetUser(user.Id)!;
        Assert.NotNull(stored.PasswordHash);
        Assert.StartsWith("$argon2", stored.PasswordHash);
    }

    [Fact]
    public void VerifyPassword_InactiveUser_ReturnsFalse()
    {
        var user = _userService.CreateUser("testuser", null, null, ["Admin"], "password123");
        _userService.DeactivateUser(user.Id);

        Assert.False(_userService.VerifyPassword("testuser", "password123"));
    }

    [Fact]
    public void IsUsingDefaultCredentials_ReturnsTrueForSeededDefaults()
    {
        // Fresh vault has only seeded admin user
        Assert.True(_vault.IsUsingDefaultCredentials());
    }

    [Fact]
    public void IsUsingDefaultCredentials_ReturnsFalseAfterAddingUser()
    {
        _userService.CreateUser("newuser", "New User", null, ["Admin"]);

        Assert.False(_vault.IsUsingDefaultCredentials());
    }

    [Fact]
    public void IsUsingDefaultCredentials_ReturnsFalseAfterRenamingAdmin()
    {
        var admin = _vault.GetUserByUsername("admin")!;
        admin.Username = "superadmin";
        _vault.UpdateUser(admin);

        Assert.False(_vault.IsUsingDefaultCredentials());
    }

    [Fact]
    public void DeactivateUser_WithProvidedUser_UsesProvidedObject()
    {
        var user = _userService.CreateUser("testuser", "Original Name", "orig@example.com", ["Admin"]);

        // Mutate the user object before passing to DeactivateUser
        user.DisplayName = "Updated Name";
        user.Email = "updated@example.com";

        _userService.DeactivateUser(user.Id, user);

        var updated = _vault.GetUser(user.Id)!;
        Assert.False(updated.IsActive);
        Assert.Equal("Updated Name", updated.DisplayName);
        Assert.Equal("updated@example.com", updated.Email);
    }

    [Fact]
    public void AssignRole_WithPreFetchedUser_SkipsVaultLookup()
    {
        _vault.AddRole(new Role { Name = "Reader", Description = "Read-only access" });
        var user = _userService.CreateUser("testuser", null, null, ["Admin"]);

        // Pre-fetch user and pass it directly
        var fetched = _vault.GetUser(user.Id)!;
        _userService.AssignRole(fetched.Id, "Reader", fetched);

        var updated = _vault.GetUser(user.Id)!;
        Assert.Contains("Admin", updated.RoleNames);
        Assert.Contains("Reader", updated.RoleNames);
    }

    [Fact]
    public void RemoveRole_WithPreFetchedUser_SkipsVaultLookup()
    {
        _vault.AddRole(new Role { Name = "Reader" });
        var user = _userService.CreateUser("testuser", null, null, ["Admin", "Reader"]);

        // Pre-fetch user and pass it directly
        var fetched = _vault.GetUser(user.Id)!;
        _userService.RemoveRole(fetched.Id, "Reader", fetched);

        var updated = _vault.GetUser(user.Id)!;
        Assert.DoesNotContain("Reader", updated.RoleNames);
        Assert.Contains("Admin", updated.RoleNames);
    }

    [Fact]
    public void ReactivateUser_WithProvidedUser_UsesProvidedObject()
    {
        var user = _userService.CreateUser("testuser", "Original Name", "orig@example.com", ["Admin"]);
        _userService.DeactivateUser(user.Id);

        // Re-read and mutate before reactivating
        var deactivated = _vault.GetUser(user.Id)!;
        deactivated.DisplayName = "Reactivated Name";
        deactivated.Email = "reactivated@example.com";

        _userService.ReactivateUser(deactivated.Id, deactivated);

        var updated = _vault.GetUser(user.Id)!;
        Assert.True(updated.IsActive);
        Assert.Equal("Reactivated Name", updated.DisplayName);
        Assert.Equal("reactivated@example.com", updated.Email);
    }

    [Fact]
    public void SetPassword_WithPreFetchedUser_SkipsVaultLookup()
    {
        var user = _userService.CreateUser("testuser", null, null, ["Admin"]);
        _userService.SetPassword(user.Id, "password123", user);
        Assert.True(_userService.VerifyPassword("testuser", "password123"));
    }

    [Fact]
    public void IsDefaultPassword_ReturnsTrueForAdminDefault()
    {
        var admin = _vault.GetUsers().First(u => u.Username == "admin");
        _userService.SetPassword(admin.Id, "admin", bypassPolicy: true);

        Assert.True(_userService.IsDefaultPassword(admin.Id));
    }

    [Fact]
    public void IsDefaultPassword_ReturnsFalseAfterChange()
    {
        var admin = _vault.GetUsers().First(u => u.Username == "admin");
        _userService.SetPassword(admin.Id, "admin", bypassPolicy: true);

        Assert.True(_userService.IsDefaultPassword(admin.Id));

        _userService.SetPassword(admin.Id, "newSecurePassword123");

        Assert.False(_userService.IsDefaultPassword(admin.Id));
    }

    [Fact]
    public void SetPassword_NonExistentUser_Throws()
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            _userService.SetPassword("nonexistent-id", "password123"));

        Assert.Contains("not found", ex.Message);
    }

    [Fact]
    public void CreateUser_WithPassword_SetsPasswordHash()
    {
        var user = _userService.CreateUser("testuser", "Test", null, ["Admin"], "mypassword");

        var stored = _vault.GetUser(user.Id)!;
        Assert.NotNull(stored.PasswordHash);
        Assert.StartsWith("$argon2", stored.PasswordHash);
    }

    [Fact]
    public void SetPassword_TooShort_Throws()
    {
        var user = _userService.CreateUser("testuser", null, null, ["Admin"]);

        var ex = Assert.Throws<ArgumentException>(() =>
            _userService.SetPassword(user.Id, "short"));

        Assert.Contains("at least 8 characters", ex.Message);
    }

    [Fact]
    public void SetPassword_DisallowedPassword_Throws()
    {
        var user = _userService.CreateUser("testuser", null, null, ["Admin"]);

        var ex = Assert.Throws<ArgumentException>(() =>
            _userService.SetPassword(user.Id, "admin"));

        Assert.Contains("not allowed", ex.Message);
    }

    [Fact]
    public void SetPassword_MeetsDefaultPolicy_Succeeds()
    {
        var user = _userService.CreateUser("testuser", null, null, ["Admin"]);

        _userService.SetPassword(user.Id, "validpass");

        var stored = _vault.GetUser(user.Id)!;
        Assert.NotNull(stored.PasswordHash);
        Assert.StartsWith("$argon2", stored.PasswordHash);
    }

    [Fact]
    public void ValidatePassword_RequireUppercase_RejectsAllLower()
    {
        var policy = new PasswordPolicyOptions { RequireUppercase = true };
        var service = CreateServiceWithPolicy(_vault, policy);

        var result = service.ValidatePassword("alllowercase");

        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, e => e.Contains("uppercase"));
    }

    [Fact]
    public void ValidatePassword_RequireDigit_RejectsNoDigit()
    {
        var policy = new PasswordPolicyOptions { RequireDigit = true };
        var service = CreateServiceWithPolicy(_vault, policy);

        var result = service.ValidatePassword("nodigitshere");

        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, e => e.Contains("digit"));
    }

    [Fact]
    public void ValidatePassword_RequireSpecialChar_RejectsNoSpecial()
    {
        var policy = new PasswordPolicyOptions { RequireSpecialChar = true };
        var service = CreateServiceWithPolicy(_vault, policy);

        var result = service.ValidatePassword("NoSpecial123");

        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, e => e.Contains("special character"));
    }

    [Fact]
    public void ValidatePassword_MultipleFailures_ReturnsAllErrors()
    {
        var policy = new PasswordPolicyOptions
        {
            MinLength = 12,
            RequireUppercase = true,
            RequireDigit = true,
            RequireSpecialChar = true,
        };
        var service = CreateServiceWithPolicy(_vault, policy);

        var result = service.ValidatePassword("short");

        Assert.False(result.IsValid);
        Assert.True(result.Errors.Count >= 3);
    }

    [Fact]
    public void SetPassword_BypassPolicy_AllowsAdminSeed()
    {
        var user = _userService.CreateUser("testuser", null, null, ["Admin"]);

        _userService.SetPassword(user.Id, "admin", bypassPolicy: true);

        var stored = _vault.GetUser(user.Id)!;
        Assert.NotNull(stored.PasswordHash);
        Assert.StartsWith("$argon2", stored.PasswordHash);
    }

    [Fact]
    public void CreateUser_WithPassword_ValidatesPolicy()
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            _userService.CreateUser("testuser", null, null, ["Admin"], "short"));

        Assert.Contains("at least 8 characters", ex.Message);
    }

    [Fact]
    public void ChangeOwnPassword_CorrectCurrentPassword_UpdatesHash()
    {
        _userService.CreateUser("testuser", "Test", null, ["Admin"], "OldPass123!");

        _userService.ChangeOwnPassword("testuser", "OldPass123!", "NewPass456!");

        Assert.True(_userService.VerifyPassword("testuser", "NewPass456!"));
        Assert.False(_userService.VerifyPassword("testuser", "OldPass123!"));
    }

    [Fact]
    public void ChangeOwnPassword_WrongCurrentPassword_ThrowsArgumentException()
    {
        _userService.CreateUser("testuser", "Test", null, ["Admin"], "OldPass123!");

        var ex = Assert.Throws<ArgumentException>(() =>
            _userService.ChangeOwnPassword("testuser", "WrongPass1!", "NewPass456!"));

        Assert.Contains("incorrect", ex.Message);
    }

    [Fact]
    public void ChangeOwnPassword_NonExistentUser_ThrowsArgumentException()
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            _userService.ChangeOwnPassword("nonexistent", "any", "any"));

        Assert.Contains("incorrect", ex.Message);
    }

    [Fact]
    public void AssignRole_InvalidatesUserCache()
    {
        var tracker = new TrackingCacheInvalidator();
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["BasicAuth:HashSecret"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
            })
            .Build();
        var svc = new UserService(_vault, config, tracker, Options.Create(new PasswordPolicyOptions()));

        _vault.AddRole(new Role { Name = "Reader", Description = "Read-only access" });
        var user = svc.CreateUser("cachetest1", null, null, ["Admin"]);

        svc.AssignRole(user.Id, "Reader");

        Assert.Contains(user.Id, tracker.InvalidatedUserIds);
    }

    [Fact]
    public void RemoveRole_InvalidatesUserCache()
    {
        var tracker = new TrackingCacheInvalidator();
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["BasicAuth:HashSecret"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
            })
            .Build();
        var svc = new UserService(_vault, config, tracker, Options.Create(new PasswordPolicyOptions()));

        _vault.AddRole(new Role { Name = "Reader" });
        var user = svc.CreateUser("cachetest2", null, null, ["Admin", "Reader"]);

        svc.RemoveRole(user.Id, "Reader");

        Assert.Contains(user.Id, tracker.InvalidatedUserIds);
    }

    [Fact]
    public void SetPassword_SetsPasswordChangedAt()
    {
        var user = _userService.CreateUser("testuser", null, null, ["Admin"]);
        Assert.Null(user.PasswordChangedAt);

        var before = DateTime.UtcNow;
        _userService.SetPassword(user.Id, "newpass123");
        var after = DateTime.UtcNow;

        var stored = _vault.GetUser(user.Id)!;
        Assert.NotNull(stored.PasswordChangedAt);
        Assert.InRange(stored.PasswordChangedAt!.Value, before, after);
    }

    [Fact]
    public void ChangeOwnPassword_SetsPasswordChangedAt()
    {
        _userService.CreateUser("testuser", null, null, ["Admin"], "oldpass12");

        var before = DateTime.UtcNow;
        _userService.ChangeOwnPassword("testuser", "oldpass12", "newpass12");
        var after = DateTime.UtcNow;

        var stored = _vault.GetUserByUsername("testuser")!;
        Assert.NotNull(stored.PasswordChangedAt);
        Assert.InRange(stored.PasswordChangedAt!.Value, before, after);
    }

    [Fact]
    public void CreateUser_WithPassword_SetsPasswordChangedAt()
    {
        var before = DateTime.UtcNow;
        var user = _userService.CreateUser("testuser", null, null, ["Admin"], "password123");
        var after = DateTime.UtcNow;

        var stored = _vault.GetUser(user.Id)!;
        Assert.NotNull(stored.PasswordChangedAt);
        Assert.InRange(stored.PasswordChangedAt!.Value, before, after);
    }

    [Fact]
    public void CreateUser_WithoutPassword_LeavesPasswordChangedAtNull()
    {
        var user = _userService.CreateUser("testuser", null, null, ["Admin"]);

        var stored = _vault.GetUser(user.Id)!;
        Assert.Null(stored.PasswordChangedAt);
    }

    [Fact]
    public void GetPolicySummary_DefaultPolicy_ReturnsExpectedText()
    {
        var policy = new PasswordPolicyOptions();

        var summary = policy.GetPolicySummary();

        Assert.Equal("Password requires: at least 8 characters, cannot be \"admin\".", summary);
    }

    [Fact]
    public void GetPolicySummary_AllFlagsEnabled_ListsAllRequirements()
    {
        var policy = new PasswordPolicyOptions
        {
            MinLength = 12,
            RequireUppercase = true,
            RequireLowercase = true,
            RequireDigit = true,
            RequireSpecialChar = true,
            DisallowedPasswords = ["admin", "password"]
        };

        var summary = policy.GetPolicySummary();

        Assert.Contains("at least 12 characters", summary);
        Assert.Contains("an uppercase letter", summary);
        Assert.Contains("a lowercase letter", summary);
        Assert.Contains("a digit", summary);
        Assert.Contains("a special character", summary);
        Assert.Contains("cannot be \"admin\", \"password\"", summary);
    }

    [Fact]
    public void GetPolicySummary_CustomMinLength_ReflectsNumber()
    {
        var policy = new PasswordPolicyOptions { MinLength = 16 };

        var summary = policy.GetPolicySummary();

        Assert.Contains("at least 16 characters", summary);
    }

    [Fact]
    public void GetPolicySummary_EmptyDisallowedPasswords_OmitsClause()
    {
        var policy = new PasswordPolicyOptions { DisallowedPasswords = [] };

        var summary = policy.GetPolicySummary();

        Assert.DoesNotContain("cannot be", summary);
        Assert.Equal("Password requires: at least 8 characters.", summary);
    }

    private class TrackingCacheInvalidator : IUserCacheInvalidator
    {
        public List<string?> InvalidatedUserIds { get; } = [];

        public void InvalidateUserCache(string? userId = null) => InvalidatedUserIds.Add(userId);
    }
}
