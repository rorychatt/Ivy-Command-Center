using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;

namespace IvyCommandCenter.Models;

public enum ResourceType
{
    Database,
    Api,
    Custom
}

public class MasterKey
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
    public string MaskedValue => Value.Length > 4
        ? new string('*', Value.Length - 4) + Value[^4..]
        : new string('*', Value.Length);

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}
