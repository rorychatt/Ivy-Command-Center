using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Services;

public class ScopedKeyService(IKeyVaultService vault, UserService userService)
{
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
        return scopedKey;
    }

    public bool ValidateAccess(string token, string resourceId, AllowedActions requestedAction)
    {
        var scopedKeys = vault.GetScopedKeys();
        var key = scopedKeys.FirstOrDefault(k => k.Token == token);

        if (key is null || !key.IsActive)
            return false;

        if (key.CreatedByUserId is not null)
        {
            var creator = vault.GetUser(key.CreatedByUserId);
            if (creator is null || !creator.IsActive)
                return false;
        }

        var permission = key.Permissions.FirstOrDefault(p => p.ResourceId == resourceId);
        if (permission is null)
            return false;

        return (permission.AllowedActions & requestedAction) == requestedAction;
    }

    public void RevokeKey(string id) => vault.RevokeScopedKey(id);
}
