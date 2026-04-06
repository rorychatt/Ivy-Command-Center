namespace Ivy.CommandCenter.Models;

/// <summary>
/// A permission grants an action on a resource type within a scope.
/// </summary>
public record Permission(string Resource, string Action, string? Scope = null)
{
    /// <summary>
    /// Checks whether this permission matches the requested resource, action, and scope.
    /// A wildcard scope ("*") matches any scope.
    /// </summary>
    public bool Matches(string resource, string action, string? scope = null)
    {
        if (!string.Equals(Resource, resource, StringComparison.OrdinalIgnoreCase))
            return false;

        if (!string.Equals(Action, action, StringComparison.OrdinalIgnoreCase))
            return false;

        if (Scope == "*")
            return true;

        if (scope is null && Scope is null)
            return true;

        return string.Equals(Scope, scope, StringComparison.OrdinalIgnoreCase);
    }
}
