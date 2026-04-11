using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;

namespace Ivy.CommandCenter.Models;

public class Role
{
    public string Id { get; set; } = Convert.ToHexString(RandomNumberGenerator.GetBytes(6)).ToLower();
    [Required] public string Name { get; set; } = "";
    public string? Description { get; set; }
    public List<RolePermission> Permissions { get; set; } = [];
    public bool IsBuiltIn { get; set; }
}

public class RolePermission
{
    [Required] public string ResourceId { get; set; } = "";
    public AllowedActions Actions { get; set; } = AllowedActions.Read;
}
