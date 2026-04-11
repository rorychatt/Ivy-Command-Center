using System.Collections.Concurrent;
using Ivy.CommandCenter.Models;
using Microsoft.Extensions.Configuration;

namespace Ivy.CommandCenter.Services;

public class ScopedKeyService(IKeyVaultService vault, IUserService userService, IConfiguration configuration) : IUserCacheInvalidator
{
    private readonly TimeSpan _userCacheTtl = TimeSpan.FromSeconds(
        int.TryParse(configuration["ScopedKeyService:CacheTtlSeconds"], out var ttl) ? ttl : 30);
    private static readonly TimeSpan SweepInterval = TimeSpan.FromSeconds(60);
    private readonly ConcurrentDictionary<string, (bool isActive, DateTime cachedAt)> _userActiveCache = new();
    private readonly ConcurrentDictionary<string, (ScopedKey key, DateTime cachedAt)> _scopedKeyCache = new();
    private DateTime _lastSweep = DateTime.UtcNow;

    public ScopedKey CreateScopedKey(string masterKeyId, string label, List<Permission> permissions, DateTime? expiresAt, string? createdByUserId = null)
    {
        var masterKey = vault.GetMasterKey(masterKeyId)
            ?? throw new ArgumentException($"Master key '{masterKeyId}' not found");

        if (createdByUserId is not null)
        {
            var user = vault.GetUser(createdByUserId)
                ?? throw new ArgumentException($"User '{createdByUserId}' not found.");

            if (!user.IsActive)
                throw new UnauthorizedAccessException($"User '{createdByUserId}' is inactive and cannot create scoped keys.");

            var effectivePermissions = userService.GetEffectivePermissions(createdByUserId);

            foreach (var requested in permissions)
            {
                if (!effectivePermissions.TryGetValue(requested.ResourceId, out var userActions)
                    && !effectivePermissions.TryGetValue("*", out userActions))
                {
                    throw new UnauthorizedAccessException(
                        $"User lacks any permissions on resource '{requested.ResourceId}'.");
                }

                if ((userActions & requested.AllowedActions) != requested.AllowedActions)
                {
                    throw new UnauthorizedAccessException(
                        $"User lacks required actions ({requested.AllowedActions}) on resource '{requested.ResourceId}'. User has: {userActions}.");
                }
            }
        }

        var scopedKey = new ScopedKey
        {
            MasterKeyId = masterKeyId,
            Label = label,
            Permissions = permissions,
            ExpiresAt = expiresAt,
            CreatedByUserId = createdByUserId
        };

        vault.AddScopedKey(scopedKey);
        InvalidateScopedKeyCache();
        return scopedKey;
    }

    public bool ValidateAccess(string token, string resourceId, AllowedActions requestedAction)
    {
        var key = GetCachedScopedKey(token);

        if (key is null || !key.IsActive)
            return false;

        if (key.CreatedByUserId is not null)
        {
            if (!IsCreatorActive(key.CreatedByUserId))
                return false;
        }

        var permission = key.Permissions.FirstOrDefault(p => p.ResourceId == resourceId);
        if (permission is null)
            return false;

        return (permission.AllowedActions & requestedAction) == requestedAction;
    }

    public void RevokeKey(string id)
    {
        vault.RevokeScopedKey(id);
        InvalidateScopedKeyCache();
    }

    public void InvalidateUserCache(string? userId = null)
    {
        if (userId is not null)
            _userActiveCache.TryRemove(userId, out _);
        else
            _userActiveCache.Clear();
    }

    public void InvalidateScopedKeyCache(string? token = null)
    {
        if (token is not null)
            _scopedKeyCache.TryRemove(token, out _);
        else
            _scopedKeyCache.Clear();
    }

    private void SweepExpiredEntries()
    {
        var now = DateTime.UtcNow;
        if (now - _lastSweep < SweepInterval)
            return;

        _lastSweep = now;

        foreach (var kvp in _scopedKeyCache)
        {
            if (now - kvp.Value.cachedAt >= _userCacheTtl)
                _scopedKeyCache.TryRemove(kvp.Key, out _);
        }

        foreach (var kvp in _userActiveCache)
        {
            if (now - kvp.Value.cachedAt >= _userCacheTtl)
                _userActiveCache.TryRemove(kvp.Key, out _);
        }
    }

    private ScopedKey? GetCachedScopedKey(string token)
    {
        SweepExpiredEntries();

        if (_scopedKeyCache.TryGetValue(token, out var cached)
            && DateTime.UtcNow - cached.cachedAt < _userCacheTtl)
        {
            return cached.key;
        }

        var scopedKeys = vault.GetScopedKeys();
        var now = DateTime.UtcNow;
        foreach (var k in scopedKeys)
            _scopedKeyCache[k.Token] = (k, now);

        return scopedKeys.FirstOrDefault(k => k.Token == token);
    }

    private bool IsCreatorActive(string userId)
    {
        SweepExpiredEntries();

        if (_userActiveCache.TryGetValue(userId, out var cached)
            && DateTime.UtcNow - cached.cachedAt < _userCacheTtl)
        {
            return cached.isActive;
        }

        var user = vault.GetUser(userId);
        var isActive = user?.IsActive ?? false;
        _userActiveCache[userId] = (isActive, DateTime.UtcNow);
        return isActive;
    }
}
