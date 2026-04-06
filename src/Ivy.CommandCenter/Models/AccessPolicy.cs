namespace Ivy.CommandCenter.Models;

/// <summary>
/// Links roles to users or groups.
/// </summary>
public class AccessPolicy
{
    public required string UserId { get; init; }
    public List<string> RoleNames { get; init; } = [];
}
