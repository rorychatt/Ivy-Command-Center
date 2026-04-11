using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Ivy.CommandCenter.Services;
using Xunit;

namespace Ivy.CommandCenter.Tests;

public class KeyRotationCheckServiceTests
{
    private static string CreateTempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "icc-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static (EncryptionService encryption, KeyVaultService vault, string tempDir) CreateServices(DateTime rotatedUtc)
    {
        var tempDir = CreateTempDir();
        var keyPath = Path.Combine(tempDir, ".vault-key");
        var metaPath = keyPath + ".meta";
        var vaultPath = Path.Combine(tempDir, "vault.json");

        // Write key
        var key = RandomNumberGenerator.GetBytes(32);
        File.WriteAllText(keyPath, Convert.ToBase64String(key));

        // Write metadata with specific rotatedUtc
        var metadata = new KeyMetadata
        {
            CreatedUtc = rotatedUtc,
            RotatedUtc = rotatedUtc,
            RotationCount = 0
        };
        File.WriteAllText(metaPath, JsonSerializer.Serialize(metadata));

        var encryption = new EncryptionService(key, metaPath);
        var store = new JsonFileVaultStore(encryption, NullLogger<JsonFileVaultStore>.Instance, tempDir, vaultPath);
        var vault = new KeyVaultService(store, encryption);

        return (encryption, vault, tempDir);
    }

    [Fact]
    public void CheckAndRotate_PolicyDisabled_NoAction()
    {
        var (encryption, vault, tempDir) = CreateServices(DateTime.UtcNow.AddDays(-100));
        try
        {
            var policy = new KeyRotationPolicy { MaxAgeDays = 0, AutoRotate = false };
            var metaBefore = encryption.GetKeyMetadata();

            var service = new KeyRotationCheckService(NullLogger<KeyRotationCheckService>.Instance);
            service.CheckAndRotate(encryption, vault, policy);

            var metaAfter = encryption.GetKeyMetadata();
            Assert.Equal(metaBefore.RotationCount, metaAfter.RotationCount);
            Assert.Equal(metaBefore.RotatedUtc, metaAfter.RotatedUtc);
        }
        finally
        {
            Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void CheckAndRotate_PolicyDisabled_LogsDisabledMessage()
    {
        var (encryption, vault, tempDir) = CreateServices(DateTime.UtcNow.AddDays(-100));
        try
        {
            var policy = new KeyRotationPolicy { MaxAgeDays = 0, AutoRotate = false };

            var logger = new ListLogger<KeyRotationCheckService>();
            var service = new KeyRotationCheckService(logger);
            service.CheckAndRotate(encryption, vault, policy);

            Assert.Contains(logger.Entries, e => e.Level == LogLevel.Information && e.Message.Contains("Running key rotation check..."));
            Assert.Contains(logger.Entries, e => e.Level == LogLevel.Information && e.Message.Contains("Key rotation policy is disabled"));
        }
        finally
        {
            Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void CheckAndRotate_KeyFresh_LogsNoRotationNeeded()
    {
        var (encryption, vault, tempDir) = CreateServices(DateTime.UtcNow);
        try
        {
            var policy = new KeyRotationPolicy { MaxAgeDays = 90, AutoRotate = false };

            var logger = new ListLogger<KeyRotationCheckService>();
            var service = new KeyRotationCheckService(logger);
            service.CheckAndRotate(encryption, vault, policy);

            Assert.Contains(logger.Entries, e => e.Level == LogLevel.Information && e.Message.Contains("Running key rotation check..."));
            Assert.Contains(logger.Entries, e => e.Level == LogLevel.Information && e.Message.Contains("No rotation needed."));
        }
        finally
        {
            Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void CheckAndRotate_KeyFresh_NoAction()
    {
        var (encryption, vault, tempDir) = CreateServices(DateTime.UtcNow);
        try
        {
            var policy = new KeyRotationPolicy { MaxAgeDays = 90, AutoRotate = true };
            var metaBefore = encryption.GetKeyMetadata();

            var service = new KeyRotationCheckService(NullLogger<KeyRotationCheckService>.Instance);
            service.CheckAndRotate(encryption, vault, policy);

            var metaAfter = encryption.GetKeyMetadata();
            Assert.Equal(metaBefore.RotationCount, metaAfter.RotationCount);
        }
        finally
        {
            Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void CheckAndRotate_KeyStale_AutoRotate_RotatesKey()
    {
        var (encryption, vault, tempDir) = CreateServices(DateTime.UtcNow.AddDays(-100));
        try
        {
            var policy = new KeyRotationPolicy { MaxAgeDays = 90, AutoRotate = true };
            var metaBefore = encryption.GetKeyMetadata();

            var service = new KeyRotationCheckService(NullLogger<KeyRotationCheckService>.Instance);
            service.CheckAndRotate(encryption, vault, policy);

            var metaAfter = encryption.GetKeyMetadata();
            Assert.Equal(metaBefore.RotationCount + 1, metaAfter.RotationCount);
            Assert.True(metaAfter.RotatedUtc > metaBefore.RotatedUtc);
        }
        finally
        {
            Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void CheckAndRotate_KeyStale_NoAutoRotate_WarnsOnly()
    {
        var (encryption, vault, tempDir) = CreateServices(DateTime.UtcNow.AddDays(-100));
        try
        {
            var policy = new KeyRotationPolicy { MaxAgeDays = 90, AutoRotate = false };
            var metaBefore = encryption.GetKeyMetadata();

            var logger = new ListLogger<KeyRotationCheckService>();
            var service = new KeyRotationCheckService(logger);
            service.CheckAndRotate(encryption, vault, policy);

            var metaAfter = encryption.GetKeyMetadata();
            Assert.Equal(metaBefore.RotationCount, metaAfter.RotationCount);
            Assert.Contains(logger.Entries, e => e.Level == LogLevel.Warning && e.Message.Contains("Run key rotation to comply"));
        }
        finally
        {
            Directory.Delete(tempDir, true);
        }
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

    private record LogEntry(LogLevel Level, string Message);
}
