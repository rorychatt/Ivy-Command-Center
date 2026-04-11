using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;

namespace Ivy.CommandCenter.Tests;

public class KeyVaultServiceEncryptionTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _vaultPath;
    private readonly EncryptionService _encryption;
    private readonly byte[] _originalKeyBytes;

    public KeyVaultServiceEncryptionTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "icc-test-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_tempDir);
        _vaultPath = Path.Combine(_tempDir, "vault.json");

        var key = RandomNumberGenerator.GetBytes(32);
        _originalKeyBytes = (byte[])key.Clone();
        _encryption = new EncryptionService(key);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, true);
    }

    private KeyVaultService CreateService() => new(new JsonFileVaultStore(_encryption, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath), _encryption);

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

    [Fact]
    public void RotateEncryptionKey_AllEntries_ReEncrypted()
    {
        var svc = CreateService();

        var mk1 = new MasterKey { Name = "Key1", Provider = "AWS", Value = "secret-value-1" };
        var mk2 = new MasterKey { Name = "Key2", Provider = "Azure", Value = "secret-value-2" };
        svc.AddMasterKey(mk1);
        svc.AddMasterKey(mk2);

        var sk1 = new ScopedKey { MasterKeyId = mk1.Id, Label = "Scope1" };
        var sk2 = new ScopedKey { MasterKeyId = mk2.Id, Label = "Scope2" };
        svc.AddScopedKey(sk1);
        svc.AddScopedKey(sk2);

        var token1 = svc.GetScopedKey(sk1.Id)!.Token;
        var token2 = svc.GetScopedKey(sk2.Id)!.Token;

        // Capture on-disk ciphertext before rotation
        var jsonBefore = File.ReadAllText(_vaultPath);

        // Rotate
        svc.RotateEncryptionKey();

        // Verify on-disk ciphertext changed after rotation
        var jsonAfter = File.ReadAllText(_vaultPath);
        Assert.NotEqual(jsonBefore, jsonAfter);

        // Verify old key triggers DecryptionFailed flag
        var oldEncryption = new EncryptionService(_originalKeyBytes);
        var oldStore = new JsonFileVaultStore(oldEncryption, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath);
        var svc3 = new KeyVaultService(oldStore, oldEncryption);

        var failedMk1 = svc3.GetMasterKey(mk1.Id)!;
        var failedMk2 = svc3.GetMasterKey(mk2.Id)!;
        var failedSk1 = svc3.GetScopedKey(sk1.Id)!;
        var failedSk2 = svc3.GetScopedKey(sk2.Id)!;

        Assert.True(failedMk1.DecryptionFailed);
        Assert.True(failedMk2.DecryptionFailed);
        Assert.True(failedSk1.DecryptionFailed);
        Assert.True(failedSk2.DecryptionFailed);

        Assert.Equal("", failedMk1.Value);
        Assert.Equal("", failedMk2.Value);
        Assert.Equal("", failedSk1.Token);
        Assert.Equal("", failedSk2.Token);

        // _encryption was mutated in-place by RotateKey() — it now holds the new key,
        // so this new service + store will decrypt with the rotated key.
        var svc2 = new KeyVaultService(new JsonFileVaultStore(_encryption, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath), _encryption);

        // All master key values should round-trip
        Assert.Equal("secret-value-1", svc2.GetMasterKey(mk1.Id)!.Value);
        Assert.Equal("secret-value-2", svc2.GetMasterKey(mk2.Id)!.Value);

        // All scoped key tokens should round-trip
        Assert.Equal(token1, svc2.GetScopedKey(sk1.Id)!.Token);
        Assert.Equal(token2, svc2.GetScopedKey(sk2.Id)!.Token);
    }

    [Fact]
    public void ScopedKey_MaskedToken_LongerThan4Chars_ShowsFirst4WithAsterisks()
    {
        var sk = new ScopedKey { Token = "icc_abc123xyz" };
        Assert.Equal("icc_*********", sk.MaskedToken);
    }

    [Fact]
    public void ScopedKey_MaskedToken_4OrFewerChars_ShowsAllAsterisks()
    {
        var sk = new ScopedKey { Token = "abcd" };
        Assert.Equal("****", sk.MaskedToken);

        var sk2 = new ScopedKey { Token = "ab" };
        Assert.Equal("**", sk2.MaskedToken);
    }

    [Fact]
    public void ScopedKey_MaskedToken_EmptyToken_ReturnsEmptyString()
    {
        var sk = new ScopedKey { Token = "" };
        Assert.Equal("", sk.MaskedToken);
    }

    [Fact]
    public async Task RotateEncryptionKeyAsync_AllEntries_ReEncrypted()
    {
        var svc = CreateService();

        var mk1 = new MasterKey { Name = "Key1", Provider = "AWS", Value = "secret-value-1" };
        var mk2 = new MasterKey { Name = "Key2", Provider = "Azure", Value = "secret-value-2" };
        svc.AddMasterKey(mk1);
        svc.AddMasterKey(mk2);

        var sk1 = new ScopedKey { MasterKeyId = mk1.Id, Label = "Scope1" };
        var sk2 = new ScopedKey { MasterKeyId = mk2.Id, Label = "Scope2" };
        svc.AddScopedKey(sk1);
        svc.AddScopedKey(sk2);

        var token1 = svc.GetScopedKey(sk1.Id)!.Token;
        var token2 = svc.GetScopedKey(sk2.Id)!.Token;

        // Capture on-disk ciphertext before rotation
        var jsonBefore = File.ReadAllText(_vaultPath);

        // Rotate using async variant
        await svc.RotateEncryptionKeyAsync();

        // Verify on-disk ciphertext changed after rotation
        var jsonAfter = File.ReadAllText(_vaultPath);
        Assert.NotEqual(jsonBefore, jsonAfter);

        // Verify old key triggers DecryptionFailed flag
        var oldEncryption = new EncryptionService(_originalKeyBytes);
        var oldStore = new JsonFileVaultStore(oldEncryption, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath);
        var svc3 = new KeyVaultService(oldStore, oldEncryption);

        Assert.True(svc3.GetMasterKey(mk1.Id)!.DecryptionFailed);
        Assert.True(svc3.GetMasterKey(mk2.Id)!.DecryptionFailed);
        Assert.True(svc3.GetScopedKey(sk1.Id)!.DecryptionFailed);
        Assert.True(svc3.GetScopedKey(sk2.Id)!.DecryptionFailed);

        Assert.Equal("", svc3.GetMasterKey(mk1.Id)!.Value);
        Assert.Equal("", svc3.GetMasterKey(mk2.Id)!.Value);
        Assert.Equal("", svc3.GetScopedKey(sk1.Id)!.Token);
        Assert.Equal("", svc3.GetScopedKey(sk2.Id)!.Token);

        // _encryption was mutated in-place by RotateKey() — it now holds the new key,
        // so this new service + store will decrypt with the rotated key.
        var svc2 = new KeyVaultService(new JsonFileVaultStore(_encryption, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath), _encryption);

        // All master key values should round-trip
        Assert.Equal("secret-value-1", svc2.GetMasterKey(mk1.Id)!.Value);
        Assert.Equal("secret-value-2", svc2.GetMasterKey(mk2.Id)!.Value);

        // All scoped key tokens should round-trip
        Assert.Equal(token1, svc2.GetScopedKey(sk1.Id)!.Token);
        Assert.Equal(token2, svc2.GetScopedKey(sk2.Id)!.Token);
    }

    [Fact]
    public async Task RotateEncryptionKeyAsync_ReportsProgress()
    {
        var svc = CreateService();

        var mk = new MasterKey { Name = "Key1", Provider = "AWS", Value = "secret-1" };
        svc.AddMasterKey(mk);

        var sk = new ScopedKey { MasterKeyId = mk.Id, Label = "Scope1" };
        svc.AddScopedKey(sk);

        var messages = new List<string>();
        var progress = new Progress<string>(msg => messages.Add(msg));

        await svc.RotateEncryptionKeyAsync(progress);

        // Allow Progress<T> callbacks to complete (they post to SynchronizationContext)
        await Task.Delay(100);

        Assert.Contains(messages, m => m.Contains("Encryption key rotated"));
        Assert.Contains(messages, m => m.Contains("Re-encrypted"));
        Assert.Contains(messages, m => m.Contains("Done."));
    }

    [Fact]
    public void ReEncryptFailedKey_SavesWithCurrentDek()
    {
        // Create a key with the original encryption
        var svc = CreateService();
        var mk = new MasterKey { Name = "TestKey", Provider = "AWS", Value = "my-secret" };
        svc.AddMasterKey(mk);

        // Rotate the DEK so the key becomes DecryptionFailed on next load
        svc.RotateEncryptionKey();

        // Load with a WRONG key to simulate decryption failure
        var wrongKey = RandomNumberGenerator.GetBytes(32);
        var wrongEncryption = new EncryptionService(wrongKey);
        var failedSvc = new KeyVaultService(
            new JsonFileVaultStore(wrongEncryption, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath),
            wrongEncryption);

        var failedKey = failedSvc.GetMasterKey(mk.Id);
        Assert.NotNull(failedKey);
        Assert.True(failedKey!.DecryptionFailed);
        Assert.Equal("", failedKey.Value);

        // Simulate re-encrypt: user enters the original plaintext value
        failedKey.Value = "my-secret";
        failedSvc.UpdateMasterKey(failedKey);

        // Reload and verify it round-trips with the wrong-key encryption (now the current DEK)
        var reloadedSvc = new KeyVaultService(
            new JsonFileVaultStore(wrongEncryption, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath),
            wrongEncryption);
        var reloadedKey = reloadedSvc.GetMasterKey(mk.Id);
        Assert.NotNull(reloadedKey);
        Assert.False(reloadedKey!.DecryptionFailed);
        Assert.Equal("my-secret", reloadedKey.Value);
    }

    [Fact]
    public void RotateEncryptionKey_BackupKeyFile_Created()
    {
        var keyPath = Path.Combine(_tempDir, ".vault-key");
        var metaPath = keyPath + ".meta";
        var originalKey = RandomNumberGenerator.GetBytes(32);
        File.WriteAllText(keyPath, Convert.ToBase64String(originalKey));

        var svc = new EncryptionService(originalKey, keyPath, metaPath);
        svc.RotateKey();

        var backupPath = keyPath + ".bak";
        Assert.True(File.Exists(backupPath), "Backup key file should be created");

        // Verify the backup contains the original key
        var backupContent = File.ReadAllText(backupPath).Trim();
        Assert.Equal(Convert.ToBase64String(originalKey), backupContent);

        // Verify the key file contains the new (rotated) key, different from original
        var newKeyContent = File.ReadAllText(keyPath).Trim();
        Assert.NotEqual(Convert.ToBase64String(originalKey), newKeyContent);
    }
}
