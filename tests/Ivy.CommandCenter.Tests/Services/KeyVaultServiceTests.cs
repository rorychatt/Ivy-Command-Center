using IvyCommandCenter.Models;
using IvyCommandCenter.Services;
using Microsoft.Extensions.Options;

namespace Ivy.CommandCenter.Tests.Services;

public class KeyVaultServiceTests : IDisposable
{
    private readonly List<string> _tempDirs = [];

    public void Dispose()
    {
        foreach (var dir in _tempDirs)
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    private KeyVaultService CreateService(string? vaultDir = null)
    {
        vaultDir ??= CreateTempDir();
        var options = Options.Create(new KeyVaultOptions { VaultDirectory = vaultDir });
        return new KeyVaultService(options);
    }

    private string CreateTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "keyvault-test-" + Guid.NewGuid().ToString("N")[..8]);
        _tempDirs.Add(dir);
        return dir;
    }

    [Fact]
    public void UsesDefaultPathWhenNoOptionsConfigured()
    {
        var options = Options.Create(new KeyVaultOptions());
        var service = new KeyVaultService(options);

        // Should not throw and default directory should be ~/.ivy-command-center
        Assert.NotNull(service);
        Assert.Empty(service.GetMasterKeys());
    }

    [Fact]
    public void UsesCustomVaultDirectory()
    {
        var tempDir = CreateTempDir();
        var service = CreateService(tempDir);

        service.AddMasterKey(new MasterKey
        {
            Name = "Test Key",
            Provider = "TestProvider",
            Value = "secret-value"
        });

        // Verify the vault.json was written to the custom directory
        Assert.True(File.Exists(Path.Combine(tempDir, "vault.json")));
        Assert.Single(service.GetMasterKeys());
    }

    [Fact]
    public void RoundTrip_MasterKeyPersistsAcrossInstances()
    {
        var tempDir = CreateTempDir();

        var service1 = CreateService(tempDir);
        service1.AddMasterKey(new MasterKey
        {
            Name = "Persistent Key",
            Provider = "TestProvider",
            Value = "my-secret"
        });

        // Create a new instance pointing to the same directory
        var service2 = CreateService(tempDir);
        var keys = service2.GetMasterKeys();

        Assert.Single(keys);
        Assert.Equal("Persistent Key", keys[0].Name);
        Assert.Equal("TestProvider", keys[0].Provider);
        // Note: Value has [JsonIgnore] so it's not persisted to disk — this is by design
        Assert.Equal("", keys[0].Value);
    }

    [Fact]
    public void IsolationTest_TwoInstancesWithDifferentPathsDontInterfere()
    {
        var dir1 = CreateTempDir();
        var dir2 = CreateTempDir();

        var service1 = CreateService(dir1);
        var service2 = CreateService(dir2);

        service1.AddMasterKey(new MasterKey
        {
            Name = "Key In Dir1",
            Provider = "Provider1",
            Value = "value1"
        });

        service2.AddMasterKey(new MasterKey
        {
            Name = "Key In Dir2",
            Provider = "Provider2",
            Value = "value2"
        });

        Assert.Single(service1.GetMasterKeys());
        Assert.Equal("Key In Dir1", service1.GetMasterKeys()[0].Name);

        Assert.Single(service2.GetMasterKeys());
        Assert.Equal("Key In Dir2", service2.GetMasterKeys()[0].Name);
    }
}
