using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using IvyCommandCenter.Models;
using IvyCommandCenter.Services;
using Xunit;

namespace Ivy.CommandCenter.Tests;

public class MigrationTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _vaultPath;
    private readonly EncryptionService _encryption;

    public MigrationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "icc-migration-test-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_tempDir);
        _vaultPath = Path.Combine(_tempDir, "vault.json");

        var key = RandomNumberGenerator.GetBytes(32);
        _encryption = new EncryptionService(key);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, true);
    }

    [Fact]
    public void Load_LegacyVault_WithPlaintextToken_DecryptsOnReload()
    {
        // Write a legacy vault.json with plaintext Token (pre-encryption format)
        var legacyJson = """
        {
          "MasterKeys": [
            {
              "Id": "mk1",
              "Name": "TestKey",
              "Provider": "AWS",
              "ResourceType": 1,
              "EncryptedValue": "",
              "MaskedValue": "",
              "CreatedAt": "2026-01-01T00:00:00Z"
            }
          ],
          "Resources": [],
          "ScopedKeys": [
            {
              "Id": "sk1",
              "MasterKeyId": "mk1",
              "Label": "Legacy Token",
              "Token": "icc_legacy-plaintext-token",
              "EncryptedToken": "",
              "Permissions": [],
              "ExpiresAt": null,
              "IsRevoked": false,
              "CreatedAt": "2026-01-01T00:00:00Z"
            }
          ]
        }
        """;
        File.WriteAllText(_vaultPath, legacyJson);

        // Load should pick up the plaintext Token via migration
        var store = new JsonFileVaultStore(_encryption, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath);
        var svc = new KeyVaultService(store, _encryption);
        var sk = svc.GetScopedKey("sk1");
        Assert.NotNull(sk);
        Assert.Equal("icc_legacy-plaintext-token", sk!.Token);

        // Trigger save by updating something
        svc.RevokeScopedKey("sk1");

        // Verify the saved file no longer contains plaintext token
        var savedJson = File.ReadAllText(_vaultPath);
        Assert.DoesNotContain("icc_legacy-plaintext-token", savedJson);
        Assert.Contains("EncryptedToken", savedJson);

        // Reload and verify token is still accessible
        var store2 = new JsonFileVaultStore(_encryption, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath);
        var svc2 = new KeyVaultService(store2, _encryption);
        var reloaded = svc2.GetScopedKey("sk1");
        Assert.NotNull(reloaded);
        Assert.Equal("icc_legacy-plaintext-token", reloaded!.Token);
    }
}
