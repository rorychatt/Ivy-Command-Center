using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;
using Ivy.CommandCenter.Helpers;

namespace Ivy.CommandCenter.Models;

public enum ResourceType
{
    Database,
    Api,
    Custom
}

public record MasterKey
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..12];

    [Required]
    public string Name { get; set; } = "";

    [Required]
    public string Provider { get; set; } = "";

    public ResourceType ResourceType { get; set; } = ResourceType.Api;

    [JsonIgnore]
    public string Value { get; set; } = "";

    public string EncryptedValue { get; set; } = "";

    [JsonIgnore]
    public bool DecryptionFailed { get; set; }

    [JsonIgnore]
    public string MaskedValue => TokenMasking.Mask(Value, position: MaskPosition.Suffix);

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}
