using System.Text.Json;
using IvyCommandCenter.Models;
using Xunit;

namespace Ivy.CommandCenter.Tests;

public class SerializationGuardTests
{
    [Fact]
    public void ScopedKey_Token_ExcludedFromJson()
    {
        var scopedKey = new ScopedKey
        {
            Id = "test-sk-001",
            MasterKeyId = "mk-001",
            Label = "Test Scoped Key",
            Token = "icc_super-secret-token-value",
            EncryptedToken = "encrypted-blob"
        };

        var json = JsonSerializer.Serialize(scopedKey);

        Assert.DoesNotContain("icc_super-secret-token-value", json);
        Assert.DoesNotContain("\"token\"", json, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void MasterKey_Value_ExcludedFromJson()
    {
        var masterKey = new MasterKey
        {
            Id = "test-mk-001",
            Name = "Test Key",
            Provider = "AWS",
            Value = "sk-very-secret-master-value",
            EncryptedValue = "encrypted-blob"
        };

        var json = JsonSerializer.Serialize(masterKey);

        Assert.DoesNotContain("sk-very-secret-master-value", json);
        Assert.DoesNotContain("\"value\"", json, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void MasterKey_MaskedValue_ExcludedFromJson()
    {
        var masterKey = new MasterKey
        {
            Id = "test-mk-002",
            Name = "Test Key",
            Provider = "Azure",
            Value = "az-key-12345678",
            EncryptedValue = "encrypted-blob"
        };

        var json = JsonSerializer.Serialize(masterKey);

        Assert.DoesNotContain("\"maskedValue\"", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("5678", json);
    }
}
