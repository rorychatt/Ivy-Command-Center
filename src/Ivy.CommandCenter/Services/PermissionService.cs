using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Services;

public class PermissionService(IKeyVaultService vault)
{
    public IReadOnlyList<Resource> GetAvailableResources(string masterKeyId)
    {
        return vault.GetResources(masterKeyId);
    }

    public List<Permission> BuildPermissions(IEnumerable<string> resourceIds, AllowedActions actions)
    {
        return resourceIds
            .Where(id => vault.GetResource(id) is not null)
            .Select(id => new Permission
            {
                ResourceId = id,
                AllowedActions = actions
            })
            .ToList();
    }

    public Dictionary<string, AllowedActions> ResolvePermissions(ScopedKey scopedKey)
    {
        var result = new Dictionary<string, AllowedActions>();

        foreach (var permission in scopedKey.Permissions)
        {
            var resource = vault.GetResource(permission.ResourceId);
            if (resource is not null)
            {
                result[resource.Name] = permission.AllowedActions;
            }
        }

        return result;
    }
}
