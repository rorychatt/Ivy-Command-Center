using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;

namespace Ivy.CommandCenter.Tests;

public class JsonFileVaultStoreTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _vaultPath;
    private readonly EncryptionService _encryption;

    public JsonFileVaultStoreTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "icc-store-test-" + Guid.NewGuid().ToString("N")[..8]);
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

    private JsonFileVaultStore CreateStore() => new(_encryption, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath);

    [Fact]
    public void Load_ReturnsEmptyData_WhenFileMissing()
    {
        var store = CreateStore();
        var data = store.Load();

        Assert.NotNull(data);
        Assert.Empty(data.MasterKeys);
        Assert.Empty(data.Resources);
        Assert.Empty(data.ScopedKeys);
        Assert.Empty(data.Users);
        Assert.Empty(data.Roles);
    }

    [Fact]
    public void Save_Load_RoundTripsData()
    {
        var store = CreateStore();
        var data = new VaultData();
        data.MasterKeys.Add(new MasterKey { Name = "TestKey", Provider = "AWS", Value = "secret-value" });
        data.Resources.Add(new Resource { MasterKeyId = data.MasterKeys[0].Id, Name = "TestResource", Path = "/test" });

        store.Save(data);

        var store2 = CreateStore();
        var loaded = store2.Load();

        Assert.Single(loaded.MasterKeys);
        Assert.Equal("TestKey", loaded.MasterKeys[0].Name);
        Assert.Equal("secret-value", loaded.MasterKeys[0].Value);
        Assert.Single(loaded.Resources);
        Assert.Equal("TestResource", loaded.Resources[0].Name);
    }

    [Fact]
    public void Load_HandlesLegacyTokenMigration()
    {
        var legacyJson = """
        {
          "MasterKeys": [],
          "Resources": [],
          "ScopedKeys": [
            {
              "Id": "sk1",
              "MasterKeyId": "mk1",
              "Label": "Legacy",
              "Token": "icc_legacy-token",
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

        var store = CreateStore();
        var data = store.Load();

        Assert.Single(data.ScopedKeys);
        Assert.Equal("icc_legacy-token", data.ScopedKeys[0].Token);
    }

    [Fact]
    public void Save_CreatesDirectory_WhenMissing()
    {
        var nestedDir = Path.Combine(_tempDir, "nested", "dir");
        var nestedPath = Path.Combine(nestedDir, "vault.json");
        var store = new JsonFileVaultStore(_encryption, NullLogger<JsonFileVaultStore>.Instance, nestedDir, nestedPath);

        store.Save(new VaultData());

        Assert.True(File.Exists(nestedPath));
    }

    [Fact]
    public void VaultData_SetupCompleted_DefaultsFalse()
    {
        var store = CreateStore();
        var data = store.Load();

        Assert.False(data.SetupCompleted);
    }

    [Fact]
    public void CompleteSetup_PersistsAcrossReload()
    {
        var store = CreateStore();
        var data = new VaultData { SetupCompleted = true };
        store.Save(data);

        var store2 = CreateStore();
        var loaded = store2.Load();

        Assert.True(loaded.SetupCompleted);
    }

    [Fact]
    public void Save_IsConcurrencySafe()
    {
        var store = CreateStore();
        var exceptions = new List<Exception>();
        var threads = new Thread[10];

        for (var i = 0; i < threads.Length; i++)
        {
            var index = i;
            threads[i] = new Thread(() =>
            {
                try
                {
                    var data = new VaultData();
                    data.MasterKeys.Add(new MasterKey
                    {
                        Name = $"Key-{index}",
                        Provider = "Test",
                        Value = $"secret-{index}"
                    });
                    store.Save(data);
                }
                catch (Exception ex)
                {
                    lock (exceptions)
                    {
                        exceptions.Add(ex);
                    }
                }
            });
        }

        foreach (var t in threads)
            t.Start();
        foreach (var t in threads)
            t.Join();

        Assert.Empty(exceptions);
        Assert.True(File.Exists(_vaultPath));

        var json = File.ReadAllText(_vaultPath);
        var result = JsonSerializer.Deserialize<VaultData>(json);
        Assert.NotNull(result);
        Assert.Single(result!.MasterKeys);
    }
}
