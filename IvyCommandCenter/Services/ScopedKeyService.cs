using IvyCommandCenter.Models;

namespace IvyCommandCenter.Services;

public class ScopedKeyService(IKeyVaultService vault)
{
    public ScopedKey CreateScopedKey(string masterKeyId, string label, List<Permission> permissions, DateTime? expiresAt)
    {
        var masterKey = vault.GetMasterKey(masterKeyId)
            ?? throw new ArgumentException($"Master key '{masterKeyId}' not found");

        var scopedKey = new ScopedKey
        {
            MasterKeyId = masterKeyId,
            Label = label,
            Permissions = permissions,
            ExpiresAt = expiresAt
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

        var permission = key.Permissions.FirstOrDefault(p => p.ResourceId == resourceId);
        if (permission is null)
            return false;

        return (permission.AllowedActions & requestedAction) == requestedAction;
    }

    public void RevokeKey(string id) => vault.RevokeScopedKey(id);
}
