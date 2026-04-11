using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;

namespace Ivy.CommandCenter.Models;

public record User
{
    public string Id { get; set; } = Convert.ToHexString(RandomNumberGenerator.GetBytes(6)).ToLower();
    [Required] public string Username { get; set; } = "";
    public string? DisplayName { get; set; }
    public string? Email { get; set; }
    public List<string> RoleNames { get; set; } = [];
    public string? PasswordHash { get; set; }
    public bool IsActive { get; set; } = true;
    public DateTime? PasswordChangedAt { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}
