using System.ComponentModel.DataAnnotations;

namespace Ivy.CommandCenter.Models;

public enum ResourceKind
{
    Table,
    Endpoint,
    Action
}

[Flags]
public enum AllowedActions
{
    None = 0,
    Read = 1,
    Write = 2,
    Delete = 4,
    Execute = 8,
    All = Read | Write | Delete | Execute
}

public record Resource
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..12];

    [Required]
    public string MasterKeyId { get; set; } = "";

    [Required]
    public string Name { get; set; } = "";

    public ResourceKind Kind { get; set; } = ResourceKind.Table;

    public string Path { get; set; } = "";

    public AllowedActions AllowedActions { get; set; } = AllowedActions.All;
}
