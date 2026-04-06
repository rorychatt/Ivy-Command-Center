namespace Ivy.CommandCenter.Models;

/// <summary>
/// Represents a request to check access.
/// </summary>
public record AccessRequest(string UserId, string Resource, string Action, string? Scope = null);
