namespace Ivy.CommandCenter.Models;

public record Permission
{
    public string ResourceId { get; set; } = "";
    public AllowedActions AllowedActions { get; set; } = AllowedActions.Read;
}
