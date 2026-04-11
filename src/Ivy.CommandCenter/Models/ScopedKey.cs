using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;
using Ivy.CommandCenter.Helpers;

namespace Ivy.CommandCenter.Models;

public record ScopedKey
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..12];

    [Required]
    public string MasterKeyId { get; set; } = "";

    [Required]
    public string Label { get; set; } = "";

    [JsonIgnore]
    public string Token { get; set; } = "";

    public string EncryptedToken { get; set; } = "";

    [JsonIgnore]
    public bool DecryptionFailed { get; set; }

    public List<Permission> Permissions { get; set; } = [];

    public DateTime? ExpiresAt { get; set; }

    public bool IsRevoked { get; set; }

    public string? CreatedByUserId { get; set; }

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    public bool IsExpired => ExpiresAt.HasValue && ExpiresAt.Value < DateTime.UtcNow;

    public bool IsActive => !IsRevoked && !IsExpired;

    public string MaskedToken => TokenMasking.Mask(Token, position: MaskPosition.Prefix);
}
