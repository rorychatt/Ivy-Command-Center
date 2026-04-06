namespace Ivy.CommandCenter.Models;

/// <summary>
/// Result of an access evaluation with details about why access was granted or denied.
/// </summary>
public record AccessResult(bool Allowed, string Reason)
{
    public static AccessResult Grant(string reason) => new(true, reason);
    public static AccessResult Deny(string reason) => new(false, reason);
}
