using System.Security.Cryptography;
using System.Text.Json;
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

            KeyRotationCheckService.CheckAndRotate(encryption, vault, policy);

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

            var output = new StringWriter();
            Console.SetOut(output);
            try
            {
                KeyRotationCheckService.CheckAndRotate(encryption, vault, policy);
            }
            finally
            {
                Console.SetOut(new StreamWriter(Console.OpenStandardOutput()) { AutoFlush = true });
            }

            var text = output.ToString();
            Assert.Contains("[Info] Running key rotation check...", text);
            Assert.Contains("[Info] Key rotation policy is disabled (MaxAgeDays=0). Skipping check.", text);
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

            var output = new StringWriter();
            Console.SetOut(output);
            try
            {
                KeyRotationCheckService.CheckAndRotate(encryption, vault, policy);
            }
            finally
            {
                Console.SetOut(new StreamWriter(Console.OpenStandardOutput()) { AutoFlush = true });
            }

            var text = output.ToString();
            Assert.Contains("[Info] Running key rotation check...", text);
            Assert.Contains("No rotation needed.", text);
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

            KeyRotationCheckService.CheckAndRotate(encryption, vault, policy);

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

            KeyRotationCheckService.CheckAndRotate(encryption, vault, policy);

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

            var output = new StringWriter();
            Console.SetOut(output);
            try
            {
                KeyRotationCheckService.CheckAndRotate(encryption, vault, policy);
            }
            finally
            {
                Console.SetOut(new StreamWriter(Console.OpenStandardOutput()) { AutoFlush = true });
            }

            var metaAfter = encryption.GetKeyMetadata();
            Assert.Equal(metaBefore.RotationCount, metaAfter.RotationCount);
            Assert.Contains("[Warning]", output.ToString());
        }
        finally
        {
            Directory.Delete(tempDir, true);
        }
    }
}
