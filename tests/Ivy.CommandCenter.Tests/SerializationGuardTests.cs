using System.Text.Json;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;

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

    [Fact]
    public void MasterKey_DecryptionFailed_NotSerialized()
    {
        var masterKey = new MasterKey
        {
            Id = "test-mk-003",
            Name = "Test Key",
            Provider = "AWS",
            Value = "",
            EncryptedValue = "encrypted-blob",
            DecryptionFailed = true
        };

        var json = JsonSerializer.Serialize(masterKey);

        Assert.DoesNotContain("decryptionFailed", json, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ScopedKey_DecryptionFailed_NotSerialized()
    {
        var scopedKey = new ScopedKey
        {
            Id = "test-sk-003",
            MasterKeyId = "mk-001",
            Label = "Test Scoped Key",
            Token = "",
            EncryptedToken = "encrypted-blob",
            DecryptionFailed = true
        };

        var json = JsonSerializer.Serialize(scopedKey);

        Assert.DoesNotContain("decryptionFailed", json, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void VaultData_FullStructure_NoSecretsInJson()
    {
        var data = new VaultData
        {
            MasterKeys = [new MasterKey
            {
                Id = "mk-001", Name = "Test", Provider = "AWS",
                Value = "sk-super-secret-master-value",
                EncryptedValue = "encrypted-blob"
            }],
            ScopedKeys = [new ScopedKey
            {
                Id = "sk-001", MasterKeyId = "mk-001", Label = "Test",
                Token = "icc_super-secret-token",
                EncryptedToken = "encrypted-blob"
            }],
            Resources = [],
            Users = [new User { Username = "admin", DisplayName = "Admin" }],
            Roles = [new Role { Name = "Admin" }]
        };

        var json = JsonSerializer.Serialize(data,
            new JsonSerializerOptions { WriteIndented = true });

        // Secrets must not appear
        Assert.DoesNotContain("sk-super-secret-master-value", json);
        Assert.DoesNotContain("icc_super-secret-token", json);
        Assert.DoesNotContain("\"value\"", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\"token\"", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\"maskedValue\"", json, StringComparison.OrdinalIgnoreCase);

        // Non-secret properties must still be present
        Assert.Contains("mk-001", json);
        Assert.Contains("sk-001", json);
        Assert.Contains("encrypted-blob", json);
        Assert.Contains("admin", json);
    }
}
