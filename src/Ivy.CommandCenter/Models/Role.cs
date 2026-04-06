namespace Ivy.CommandCenter.Models;

/// <summary>
/// A role groups a set of permissions under a named identifier.
/// </summary>
public class Role
{
    public required string Name { get; init; }
    public string? Description { get; init; }
    public List<Permission> Permissions { get; init; } = [];

    public bool HasPermission(string resource, string action, string? scope = null)
    {
        return Permissions.Any(p => p.Matches(resource, action, scope));
    }
}
