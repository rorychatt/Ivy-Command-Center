namespace Ivy.CommandCenter.Models;

public class Permission
{
    public string ResourceId { get; set; } = "";
    public AllowedActions AllowedActions { get; set; } = AllowedActions.Read;
}
