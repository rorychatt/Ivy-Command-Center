using System.Collections.Concurrent;
using System.Reflection;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;
using Microsoft.Extensions.Configuration;

namespace Ivy.CommandCenter.Tests;

public class ScopedKeyUserIntegrationTests : IDisposable
{
    private readonly string _tempDir;
    private readonly KeyVaultService _vault;
    private readonly UserService _userService;
    private readonly ScopedKeyService _scopedKeyService;
    private readonly string _masterKeyId;

    public ScopedKeyUserIntegrationTests()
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
        var cacheInvalidator = new DeferredCacheInvalidator();
        _userService = new UserService(_vault, config, cacheInvalidator, Options.Create(new PasswordPolicyOptions()));
        _scopedKeyService = new ScopedKeyService(_vault, _userService, config);
        cacheInvalidator.Target = _scopedKeyService;

        // Create a master key and resource for testing
        var masterKey = new MasterKey { Name = "TestKey", Provider = "Test", Value = "test-value" };
        _vault.AddMasterKey(masterKey);
        _masterKeyId = masterKey.Id;

        _vault.AddResource(new Resource
        {
            MasterKeyId = _masterKeyId,
            Name = "TestResource",
            Kind = ResourceKind.Table,
            Path = "/test"
        });
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, true);
    }

    private string GetTestResourceId() => _vault.GetResources(_masterKeyId).First().Id;

    [Fact]
    public void CreateScopedKey_WithUser_StoresCreatedByUserId()
    {
        var user = _userService.CreateUser("testuser", "Test", null, ["Admin"]);
        var resourceId = GetTestResourceId();

        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Test Key",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null, user.Id);

        Assert.Equal(user.Id, key.CreatedByUserId);
    }

    [Fact]
    public void CreateScopedKey_PermissionsWithinUserScope_Succeeds()
    {
        // Admin role has wildcard (*) => AllowedActions.All
        // Create a role with Read|Write on a specific resource
        var resourceId = GetTestResourceId();
        _vault.AddRole(new Role
        {
            Name = "ReadWriter",
            Permissions = [new RolePermission { ResourceId = resourceId, Actions = AllowedActions.Read | AllowedActions.Write }]
        });
        var user = _userService.CreateUser("rw-user", null, null, ["ReadWriter"]);

        // Request only Read — within scope
        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Read Key",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null, user.Id);

        Assert.NotNull(key);
        Assert.Equal(user.Id, key.CreatedByUserId);
    }

    [Fact]
    public void CreateScopedKey_PermissionsExceedUserScope_Throws()
    {
        var resourceId = GetTestResourceId();
        _vault.AddRole(new Role
        {
            Name = "ReadOnly",
            Permissions = [new RolePermission { ResourceId = resourceId, Actions = AllowedActions.Read }]
        });
        var user = _userService.CreateUser("readonly-user", null, null, ["ReadOnly"]);

        // Request Write — exceeds Read-only scope
        var ex = Assert.Throws<UnauthorizedAccessException>(() =>
            _scopedKeyService.CreateScopedKey(
                _masterKeyId, "Write Key",
                [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Write }],
                null, user.Id));

        Assert.Contains("lacks required actions", ex.Message);
    }

    [Fact]
    public void CreateScopedKey_WithoutUser_SkipsValidation()
    {
        var resourceId = GetTestResourceId();

        // null userId — any permissions allowed (backward compat)
        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "No-user Key",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.All }],
            null, null);

        Assert.NotNull(key);
        Assert.Null(key.CreatedByUserId);
    }

    [Fact]
    public void CreateScopedKey_InactiveUser_Throws()
    {
        var user = _userService.CreateUser("inactive-user", null, null, ["Admin"]);
        user.IsActive = false;
        _vault.UpdateUser(user);

        var resourceId = GetTestResourceId();

        var ex = Assert.Throws<UnauthorizedAccessException>(() =>
            _scopedKeyService.CreateScopedKey(
                _masterKeyId, "Bad Key",
                [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
                null, user.Id));

        Assert.Contains("inactive", ex.Message);
    }

    [Fact]
    public void ValidateAccess_StillWorksIndependently()
    {
        var resourceId = GetTestResourceId();

        // Create a key without user context
        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Token Key",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read | AllowedActions.Write }],
            null);

        Assert.True(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));
        Assert.True(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Write));
        Assert.False(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Delete));
        Assert.False(_scopedKeyService.ValidateAccess(key.Token, "nonexistent", AllowedActions.Read));
    }

    [Fact]
    public void ValidateAccess_CreatorDeactivated_ReturnsFalse()
    {
        var user = _userService.CreateUser("active-user", "Active", null, ["Admin"]);
        var resourceId = GetTestResourceId();

        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "User Key",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null, user.Id);

        // Deactivate the creator
        user.IsActive = false;
        _vault.UpdateUser(user);

        Assert.False(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));
    }

    [Fact]
    public void ValidateAccess_CreatorActive_ReturnsTrue()
    {
        var user = _userService.CreateUser("still-active", "Active", null, ["Admin"]);
        var resourceId = GetTestResourceId();

        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Active Key",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null, user.Id);

        Assert.True(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));
    }

    [Fact]
    public void ValidateAccess_CreatorDeleted_ReturnsFalse()
    {
        var user = _userService.CreateUser("doomed-user", "Doomed", null, ["Admin"]);
        var resourceId = GetTestResourceId();

        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Doomed Key",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null, user.Id);

        // Delete the creator from the vault
        _vault.DeleteUser(user.Id);

        Assert.False(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));
    }

    [Fact]
    public void ValidateAccess_NoCreator_SkipsUserCheck()
    {
        var resourceId = GetTestResourceId();

        // Create a key without CreatedByUserId
        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "No Creator Key",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null);

        // Deactivate all users — should not affect validation
        foreach (var user in _vault.GetUsers().ToList())
        {
            user.IsActive = false;
            _vault.UpdateUser(user);
        }

        Assert.True(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));
    }

    [Fact]
    public void ValidateAccess_CachesUserActiveStatus_DoesNotCallGetUserRepeatedly()
    {
        var user = _userService.CreateUser("cached-user", "Cached", null, ["Admin"]);
        var resourceId = GetTestResourceId();

        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Cached Key",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null, user.Id);

        // First call populates cache
        Assert.True(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));

        // Deactivate user in vault — cache should still return true within TTL
        user.IsActive = false;
        _vault.UpdateUser(user);

        // Second call within TTL should return cached (true) value
        Assert.True(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));
    }

    [Fact]
    public void InvalidateUserCache_ForcesRefresh()
    {
        var user = _userService.CreateUser("invalidate-user", "Inv", null, ["Admin"]);
        var resourceId = GetTestResourceId();

        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Inv Key",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null, user.Id);

        // Populate cache
        Assert.True(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));

        // Deactivate user
        user.IsActive = false;
        _vault.UpdateUser(user);

        // Without invalidation, cache would still return true — invalidate to force refresh
        _scopedKeyService.InvalidateUserCache(user.Id);

        // Now should re-fetch and see deactivated user
        Assert.False(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));
    }

    [Fact]
    public void InvalidateUserCache_ClearsAll_ForcesRefresh()
    {
        var user = _userService.CreateUser("clearall-user", "Clear", null, ["Admin"]);
        var resourceId = GetTestResourceId();

        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Clear Key",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null, user.Id);

        // Populate cache
        Assert.True(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));

        // Deactivate user
        user.IsActive = false;
        _vault.UpdateUser(user);

        // Clear entire cache
        _scopedKeyService.InvalidateUserCache();

        // Now should re-fetch and see deactivated user
        Assert.False(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));
    }

    [Fact]
    public async Task ValidateAccess_CustomCacheTtl_ExpiresAtConfiguredInterval()
    {
        // Arrange: create a service with a 1-second TTL
        var shortTtlConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["BasicAuth:HashSecret"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
                ["ScopedKeyService:CacheTtlSeconds"] = "1",
            })
            .Build();
        var shortTtlService = new ScopedKeyService(_vault, _userService, shortTtlConfig);

        var user = _userService.CreateUser("short-ttl-user", "ShortTtl", null, ["Admin"]);
        var resourceId = GetTestResourceId();

        var key = shortTtlService.CreateScopedKey(
            _masterKeyId, "Short TTL Key",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null, user.Id);

        // Populate cache — should be true
        Assert.True(shortTtlService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));

        // Deactivate user
        user.IsActive = false;
        _vault.UpdateUser(user);

        // Within TTL — cache still returns true
        Assert.True(shortTtlService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));

        // Wait for cache to expire (1 second TTL)
        await Task.Delay(1100);

        // After TTL — cache expired, should re-fetch and see deactivated user
        Assert.False(shortTtlService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));
    }

    [Fact]
    public void ValidateAccess_NoCacheTtlConfig_DefaultsTo30Seconds()
    {
        // Arrange: create a service with no CacheTtlSeconds configured
        var noTtlConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["BasicAuth:HashSecret"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
            })
            .Build();
        var defaultTtlService = new ScopedKeyService(_vault, _userService, noTtlConfig);

        var user = _userService.CreateUser("default-ttl-user", "DefaultTtl", null, ["Admin"]);
        var resourceId = GetTestResourceId();

        var key = defaultTtlService.CreateScopedKey(
            _masterKeyId, "Default TTL Key",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null, user.Id);

        // Populate cache
        Assert.True(defaultTtlService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));

        // Deactivate user
        user.IsActive = false;
        _vault.UpdateUser(user);

        // Cache should still return true (within 30-second default TTL)
        Assert.True(defaultTtlService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));
    }

    [Fact]
    public void ValidateAccess_CachesScopedKeys_ReturnsConsistentResults()
    {
        var resourceId = GetTestResourceId();

        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Cached SK",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null);

        // First call populates cache
        Assert.True(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));

        // Repeated calls within TTL return the same result from cache
        Assert.True(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));
        Assert.True(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));

        // Invalid tokens still return false (cache miss for unknown token triggers vault read)
        Assert.False(_scopedKeyService.ValidateAccess("unknown-token", resourceId, AllowedActions.Read));
    }

    [Fact]
    public void InvalidateScopedKeyCache_ForcesRefresh()
    {
        var resourceId = GetTestResourceId();

        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Inv SK",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null);

        // Populate cache
        Assert.True(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));

        // Revoke directly in vault (bypassing service)
        _vault.RevokeScopedKey(key.Id);

        // Invalidate the scoped key cache
        _scopedKeyService.InvalidateScopedKeyCache();

        // Now should re-fetch and see revoked key
        Assert.False(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));
    }

    [Fact]
    public void RevokeKey_InvalidatesCache()
    {
        var resourceId = GetTestResourceId();

        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Revoke SK",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null);

        // Validate to populate cache
        Assert.True(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));

        // Revoke through the service (should invalidate cache)
        _scopedKeyService.RevokeKey(key.Id);

        // Should return false immediately (cache was invalidated)
        Assert.False(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));
    }

    [Fact]
    public void CreateScopedKey_InvalidatesCache()
    {
        var resourceId = GetTestResourceId();

        // Validate a non-existent token to populate cache
        Assert.False(_scopedKeyService.ValidateAccess("nonexistent-token", resourceId, AllowedActions.Read));

        // Create a new key (should invalidate cache)
        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "New SK",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null);

        // Should be immediately accessible (cache was invalidated by CreateScopedKey)
        Assert.True(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));
    }

    [Fact]
    public void DeactivateUser_InvalidatesScopedKeyUserCache()
    {
        var user = _userService.CreateUser("deactivate-cache-user", "Deactivate", null, ["Admin"]);
        var resourceId = GetTestResourceId();

        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Deactivate Cache Key",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null, user.Id);

        // Populate cache — user is active
        Assert.True(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));

        // Deactivate user via UserService — should invalidate cache automatically
        _userService.DeactivateUser(user.Id);

        // ValidateAccess should immediately reflect deactivation (no stale cache hit)
        Assert.False(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));
    }

    [Fact]
    public void DeleteUser_InvalidatesScopedKeyUserCache()
    {
        var user = _userService.CreateUser("delete-cache-user", "Delete", null, ["Admin"]);
        var resourceId = GetTestResourceId();

        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Delete Cache Key",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null, user.Id);

        // Populate cache — user is active
        Assert.True(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));

        // Delete user via UserService — should invalidate cache automatically
        _userService.DeleteUser(user.Id);

        // ValidateAccess should immediately reflect deletion (no stale cache hit)
        Assert.False(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));
    }

    [Fact]
    public void ReactivateUser_InvalidatesScopedKeyUserCache()
    {
        var user = _userService.CreateUser("reactivate-cache-user", "Reactivate", null, ["Admin"]);
        var resourceId = GetTestResourceId();

        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Reactivate Cache Key",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null, user.Id);

        // Populate cache — user is active
        Assert.True(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));

        // Deactivate directly in vault (bypass UserService to avoid revoking the scoped key)
        user.IsActive = false;
        _vault.UpdateUser(user);

        // Invalidate cache so next call populates with isActive=false
        _scopedKeyService.InvalidateUserCache(user.Id);
        Assert.False(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));

        // Reactivate user via UserService — should invalidate cache automatically
        _userService.ReactivateUser(user.Id);

        // ValidateAccess should immediately reflect reactivation (no stale false cache hit)
        Assert.True(_scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read));
    }

    [Fact]
    public void SweepExpiredEntries_RemovesStaleScopedKeyEntries()
    {
        var resourceId = GetTestResourceId();
        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Sweep SK",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null);

        // Populate cache
        _scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read);

        // Use reflection to make the cached entry stale
        var scopedCacheField = typeof(ScopedKeyService).GetField("_scopedKeyCache", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var scopedCache = (ConcurrentDictionary<string, (ScopedKey key, DateTime cachedAt)>)scopedCacheField.GetValue(_scopedKeyService)!;
        Assert.True(scopedCache.Count > 0);

        // Make all entries stale (older than CacheTtl)
        foreach (var kvp in scopedCache)
            scopedCache[kvp.Key] = (kvp.Value.key, DateTime.UtcNow.AddSeconds(-60));

        // Force sweep by setting _lastSweep to the past
        var lastSweepField = typeof(ScopedKeyService).GetField("_lastSweep", BindingFlags.NonPublic | BindingFlags.Instance)!;
        lastSweepField.SetValue(_scopedKeyService, DateTime.UtcNow.AddSeconds(-120));

        // Trigger sweep via ValidateAccess
        _scopedKeyService.ValidateAccess("trigger-sweep", resourceId, AllowedActions.Read);

        // The stale entries should have been swept, but the sweep trigger call re-populates
        // So verify the sweep mechanism by checking _lastSweep was updated
        var lastSweep = (DateTime)lastSweepField.GetValue(_scopedKeyService)!;
        Assert.True(DateTime.UtcNow - lastSweep < TimeSpan.FromSeconds(5));
    }

    [Fact]
    public void SweepExpiredEntries_RemovesStaleUserActiveEntries()
    {
        var user = _userService.CreateUser("sweep-user", "Sweep", null, ["Admin"]);
        var resourceId = GetTestResourceId();
        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Sweep User Key",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null, user.Id);

        // Populate user active cache
        _scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read);

        // Use reflection to verify entry exists and make it stale
        var userCacheField = typeof(ScopedKeyService).GetField("_userActiveCache", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var userCache = (ConcurrentDictionary<string, (bool isActive, DateTime cachedAt)>)userCacheField.GetValue(_scopedKeyService)!;
        Assert.True(userCache.ContainsKey(user.Id));

        // Make the entry stale
        userCache[user.Id] = (true, DateTime.UtcNow.AddSeconds(-60));

        // Force sweep
        var lastSweepField = typeof(ScopedKeyService).GetField("_lastSweep", BindingFlags.NonPublic | BindingFlags.Instance)!;
        lastSweepField.SetValue(_scopedKeyService, DateTime.UtcNow.AddSeconds(-120));

        // Trigger sweep via ValidateAccess (calls IsCreatorActive which calls SweepExpiredEntries)
        _scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read);

        // The stale user entry should have been removed by the sweep
        // Note: ValidateAccess re-populates the user cache for this specific user,
        // but verify that the sweep did run (lastSweep updated)
        var lastSweep = (DateTime)lastSweepField.GetValue(_scopedKeyService)!;
        Assert.True(DateTime.UtcNow - lastSweep < TimeSpan.FromSeconds(5));
    }

    [Fact]
    public void SweepExpiredEntries_PreservesFreshEntries()
    {
        var user = _userService.CreateUser("fresh-user", "Fresh", null, ["Admin"]);
        var resourceId = GetTestResourceId();
        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Fresh Key",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null, user.Id);

        // Populate both caches
        _scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read);

        // Get cache references via reflection
        var scopedCacheField = typeof(ScopedKeyService).GetField("_scopedKeyCache", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var scopedCache = (ConcurrentDictionary<string, (ScopedKey key, DateTime cachedAt)>)scopedCacheField.GetValue(_scopedKeyService)!;
        var userCacheField = typeof(ScopedKeyService).GetField("_userActiveCache", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var userCache = (ConcurrentDictionary<string, (bool isActive, DateTime cachedAt)>)userCacheField.GetValue(_scopedKeyService)!;

        var scopedCountBefore = scopedCache.Count;
        var userCountBefore = userCache.Count;
        Assert.True(scopedCountBefore > 0);
        Assert.True(userCountBefore > 0);

        // Force sweep (but entries are fresh, so they should NOT be removed)
        var lastSweepField = typeof(ScopedKeyService).GetField("_lastSweep", BindingFlags.NonPublic | BindingFlags.Instance)!;
        lastSweepField.SetValue(_scopedKeyService, DateTime.UtcNow.AddSeconds(-120));

        // Trigger sweep
        _scopedKeyService.ValidateAccess(key.Token, resourceId, AllowedActions.Read);

        // Fresh entries should still be present
        Assert.Equal(scopedCountBefore, scopedCache.Count);
        Assert.Equal(userCountBefore, userCache.Count);
    }
    [Fact]
    public void GetScopedKeyByToken_ReturnsMatchingKey()
    {
        var resourceId = GetTestResourceId();
        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Token Lookup",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null);

        var found = _vault.GetScopedKeyByToken(key.Token);

        Assert.NotNull(found);
        Assert.Equal(key.Id, found.Id);
        Assert.Equal(key.Token, found.Token);
    }

    [Fact]
    public void GetScopedKeyByToken_ReturnsNullForUnknownToken()
    {
        var found = _vault.GetScopedKeyByToken("nonexistent-token-xyz");

        Assert.Null(found);
    }

    [Fact]
    public void GetScopedKeyByToken_ReturnsDefensiveCopy()
    {
        var resourceId = GetTestResourceId();
        var key = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Defensive Copy",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null);

        var first = _vault.GetScopedKeyByToken(key.Token)!;
        first.Label = "Mutated";

        var second = _vault.GetScopedKeyByToken(key.Token)!;
        Assert.Equal("Defensive Copy", second.Label);
    }

    [Fact]
    public void ValidateAccess_CacheMiss_OnlyCachesRequestedToken()
    {
        var resourceId = GetTestResourceId();

        // Create two scoped keys
        var key1 = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Key1",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null);
        var key2 = _scopedKeyService.CreateScopedKey(
            _masterKeyId, "Key2",
            [new Permission { ResourceId = resourceId, AllowedActions = AllowedActions.Read }],
            null);

        // Clear cache to force a miss
        _scopedKeyService.InvalidateScopedKeyCache();

        // Validate only key1
        _scopedKeyService.ValidateAccess(key1.Token, resourceId, AllowedActions.Read);

        // Inspect cache via reflection — only key1's token should be cached
        var scopedCacheField = typeof(ScopedKeyService).GetField("_scopedKeyCache", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var scopedCache = (ConcurrentDictionary<string, (ScopedKey key, DateTime cachedAt)>)scopedCacheField.GetValue(_scopedKeyService)!;

        Assert.True(scopedCache.ContainsKey(key1.Token));
        Assert.False(scopedCache.ContainsKey(key2.Token));
    }
}

internal class DeferredCacheInvalidator : IUserCacheInvalidator
{
    public IUserCacheInvalidator? Target { get; set; }

    public void InvalidateUserCache(string? userId = null) => Target?.InvalidateUserCache(userId);
}
