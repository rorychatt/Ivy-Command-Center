using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;
using Xunit;

namespace Ivy.CommandCenter.Tests;

public class JsonFileVaultStoreDecryptionFailureTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _vaultPath;

    public JsonFileVaultStoreDecryptionFailureTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "icc-decrypt-test-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_tempDir);
        _vaultPath = Path.Combine(_tempDir, "vault.json");
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, true);
    }

    [Fact]
    public void Load_WithCorruptedMasterKeyEncryption_SetsValueToEmpty()
    {
        // Encrypt with key1
        var key1 = RandomNumberGenerator.GetBytes(32);
        var encryption1 = new EncryptionService(key1);

        var store1 = new JsonFileVaultStore(encryption1, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath);
        var data = new VaultData();
        data.MasterKeys.Add(new MasterKey { Name = "TestKey", Provider = "AWS", Value = "secret-value" });
        store1.Save(data);

        // Load with key2 (different key)
        var key2 = RandomNumberGenerator.GetBytes(32);
        var encryption2 = new EncryptionService(key2);

        var store2 = new JsonFileVaultStore(encryption2, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath);
        var loaded = store2.Load();

        Assert.Single(loaded.MasterKeys);
        Assert.Equal("", loaded.MasterKeys[0].Value);
    }

    [Fact]
    public void Load_WithCorruptedScopedKeyEncryption_SetsTokenToEmpty()
    {
        // Encrypt with key1
        var key1 = RandomNumberGenerator.GetBytes(32);
        var encryption1 = new EncryptionService(key1);

        var store1 = new JsonFileVaultStore(encryption1, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath);
        var data = new VaultData();
        data.ScopedKeys.Add(new ScopedKey
        {
            MasterKeyId = "mk1",
            Label = "Test Scope",
            Token = "icc_test-token-value"
        });
        // Manually encrypt the token since Save() encrypts Token -> EncryptedToken
        store1.Save(data);

        // Load with key2 (different key)
        var key2 = RandomNumberGenerator.GetBytes(32);
        var encryption2 = new EncryptionService(key2);

        var store2 = new JsonFileVaultStore(encryption2, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath);
        var loaded = store2.Load();

        Assert.Single(loaded.ScopedKeys);
        Assert.Equal("", loaded.ScopedKeys[0].Token);
    }

    [Fact]
    public void Load_MasterKey_DecryptionFails_SetsDecryptionFailedTrue()
    {
        var key1 = RandomNumberGenerator.GetBytes(32);
        var encryption1 = new EncryptionService(key1);

        var store1 = new JsonFileVaultStore(encryption1, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath);
        var data = new VaultData();
        data.MasterKeys.Add(new MasterKey { Name = "TestKey", Provider = "AWS", Value = "secret-value" });
        store1.Save(data);

        var key2 = RandomNumberGenerator.GetBytes(32);
        var encryption2 = new EncryptionService(key2);

        var store2 = new JsonFileVaultStore(encryption2, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath);
        var loaded = store2.Load();

        Assert.Single(loaded.MasterKeys);
        Assert.True(loaded.MasterKeys[0].DecryptionFailed);
        Assert.Equal("", loaded.MasterKeys[0].Value);
    }

    [Fact]
    public void Load_ScopedKey_DecryptionFails_SetsDecryptionFailedTrue()
    {
        var key1 = RandomNumberGenerator.GetBytes(32);
        var encryption1 = new EncryptionService(key1);

        var store1 = new JsonFileVaultStore(encryption1, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath);
        var data = new VaultData();
        data.ScopedKeys.Add(new ScopedKey
        {
            MasterKeyId = "mk1",
            Label = "Test Scope",
            Token = "icc_test-token-value"
        });
        store1.Save(data);

        var key2 = RandomNumberGenerator.GetBytes(32);
        var encryption2 = new EncryptionService(key2);

        var store2 = new JsonFileVaultStore(encryption2, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath);
        var loaded = store2.Load();

        Assert.Single(loaded.ScopedKeys);
        Assert.True(loaded.ScopedKeys[0].DecryptionFailed);
        Assert.Equal("", loaded.ScopedKeys[0].Token);
    }

    [Fact]
    public void Load_SuccessfulDecryption_DecryptionFailedIsFalse()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var encryption = new EncryptionService(key);

        var store = new JsonFileVaultStore(encryption, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath);
        var data = new VaultData();
        data.MasterKeys.Add(new MasterKey { Name = "TestKey", Provider = "AWS", Value = "secret-value" });
        data.ScopedKeys.Add(new ScopedKey
        {
            MasterKeyId = "mk1",
            Label = "Test Scope",
            Token = "icc_test-token"
        });
        store.Save(data);

        var loaded = store.Load();

        Assert.Single(loaded.MasterKeys);
        Assert.False(loaded.MasterKeys[0].DecryptionFailed);
        Assert.Equal("secret-value", loaded.MasterKeys[0].Value);

        Assert.Single(loaded.ScopedKeys);
        Assert.False(loaded.ScopedKeys[0].DecryptionFailed);
        Assert.Equal("icc_test-token", loaded.ScopedKeys[0].Token);
    }

    [Fact]
    public void Load_WithCorruptedEncryption_LogsWarning()
    {
        // Encrypt with key1
        var key1 = RandomNumberGenerator.GetBytes(32);
        var encryption1 = new EncryptionService(key1);

        var store1 = new JsonFileVaultStore(encryption1, NullLogger<JsonFileVaultStore>.Instance, _tempDir, _vaultPath);
        var data = new VaultData();
        data.MasterKeys.Add(new MasterKey { Id = "mk-test", Name = "TestKey", Provider = "AWS", Value = "secret" });
        data.ScopedKeys.Add(new ScopedKey
        {
            Id = "sk-test",
            MasterKeyId = "mk-test",
            Label = "Test Scope",
            Token = "icc_token"
        });
        store1.Save(data);

        // Load with key2 using a capturing logger
        var key2 = RandomNumberGenerator.GetBytes(32);
        var encryption2 = new EncryptionService(key2);
        var logger = new ListLogger<JsonFileVaultStore>();

        var store2 = new JsonFileVaultStore(encryption2, logger, _tempDir, _vaultPath);
        store2.Load();

        Assert.Equal(2, logger.Entries.Count);

        Assert.Equal(LogLevel.Warning, logger.Entries[0].Level);
        Assert.Contains("MasterKey", logger.Entries[0].Message);
        Assert.Contains("TestKey", logger.Entries[0].Message);
        Assert.Contains("mk-test", logger.Entries[0].Message);

        Assert.Equal(LogLevel.Warning, logger.Entries[1].Level);
        Assert.Contains("ScopedKey", logger.Entries[1].Message);
        Assert.Contains("Test Scope", logger.Entries[1].Message);
        Assert.Contains("sk-test", logger.Entries[1].Message);
    }

    private class ListLogger<T> : ILogger<T>
    {
        public List<LogEntry> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            Entries.Add(new LogEntry(logLevel, formatter(state, exception)));
        }
    }

    public record LogEntry(LogLevel Level, string Message);
}
