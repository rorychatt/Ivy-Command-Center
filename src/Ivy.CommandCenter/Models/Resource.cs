namespace Ivy.CommandCenter.Models;

/// <summary>
/// Represents a protectable resource (database, project, app).
/// </summary>
public class Resource
{
    public required string Type { get; init; }
    public required string Name { get; init; }
    public string? Description { get; init; }
}
