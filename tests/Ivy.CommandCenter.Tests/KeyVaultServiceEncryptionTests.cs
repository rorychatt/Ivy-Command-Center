using System.Security.Cryptography;
using IvyCommandCenter.Models;
using IvyCommandCenter.Services;
using Xunit;

namespace Ivy.CommandCenter.Tests;

public class KeyVaultServiceEncryptionTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _vaultPath;
    private readonly EncryptionService _encryption;

    public KeyVaultServiceEncryptionTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "icc-test-" + Guid.NewGuid().ToString("N")[..8]);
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

    private KeyVaultService CreateService() => new(new JsonFileVaultStore(_encryption, _tempDir, _vaultPath));

    [Fact]
    public void MasterKey_Value_RoundTrips_Through_SaveLoad()
    {
        var svc = CreateService();
        var key = new MasterKey { Name = "TestKey", Provider = "AWS", Value = "super-secret-123" };
        svc.AddMasterKey(key);

        var svc2 = CreateService();
        var loaded = svc2.GetMasterKey(key.Id);

        Assert.NotNull(loaded);
        Assert.Equal("super-secret-123", loaded!.Value);
    }

    [Fact]
    public void MasterKey_Value_NotInPlaintext_OnDisk()
    {
        var svc = CreateService();
        var key = new MasterKey { Name = "TestKey", Provider = "AWS", Value = "super-secret-123" };
        svc.AddMasterKey(key);

        var json = File.ReadAllText(_vaultPath);
        Assert.DoesNotContain("super-secret-123", json);
        Assert.Contains("EncryptedValue", json);
    }

    [Fact]
    public void ScopedKey_Token_RoundTrips_Through_SaveLoad()
    {
        var svc = CreateService();
        var mk = new MasterKey { Name = "TestKey", Provider = "AWS", Value = "key-value" };
        svc.AddMasterKey(mk);

        var sk = new ScopedKey { MasterKeyId = mk.Id, Label = "Test Scope" };
        svc.AddScopedKey(sk);

        var generatedToken = svc.GetScopedKey(sk.Id)!.Token;
        Assert.StartsWith("icc_", generatedToken);

        var svc2 = CreateService();
        var loaded = svc2.GetScopedKey(sk.Id);

        Assert.NotNull(loaded);
        Assert.Equal(generatedToken, loaded!.Token);
    }

    [Fact]
    public void ScopedKey_Token_NotInPlaintext_OnDisk()
    {
        var svc = CreateService();
        var mk = new MasterKey { Name = "TestKey", Provider = "AWS", Value = "key-value" };
        svc.AddMasterKey(mk);

        var sk = new ScopedKey { MasterKeyId = mk.Id, Label = "Test Scope" };
        svc.AddScopedKey(sk);

        var token = svc.GetScopedKey(sk.Id)!.Token;
        var json = File.ReadAllText(_vaultPath);

        Assert.DoesNotContain(token, json);
        Assert.Contains("EncryptedToken", json);
    }
}
