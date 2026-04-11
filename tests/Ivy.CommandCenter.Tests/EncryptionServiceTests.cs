using System.Security.Cryptography;
using IvyCommandCenter.Services;
using Xunit;

namespace Ivy.CommandCenter.Tests;

public class EncryptionServiceTests
{
    private static EncryptionService CreateService()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        return new EncryptionService(key);
    }

    [Fact]
    public void Encrypt_Decrypt_RoundTrip()
    {
        var svc = CreateService();
        var plaintext = "my-secret-api-key-12345";

        var encrypted = svc.Encrypt(plaintext);
        var decrypted = svc.Decrypt(encrypted);

        Assert.Equal(plaintext, decrypted);
    }

    [Fact]
    public void Encrypt_EmptyString_ReturnsEmpty()
    {
        var svc = CreateService();

        Assert.Equal("", svc.Encrypt(""));
        Assert.Equal("", svc.Decrypt(""));
    }

    [Fact]
    public void Encrypt_LongString_RoundTrips()
    {
        var svc = CreateService();
        var plaintext = new string('A', 10_000);

        var encrypted = svc.Encrypt(plaintext);
        var decrypted = svc.Decrypt(encrypted);

        Assert.Equal(plaintext, decrypted);
    }

    [Fact]
    public void Encrypt_SpecialCharacters_RoundTrips()
    {
        var svc = CreateService();
        var plaintext = "p@$$w0rd!#%^&*()_+{}|:<>?~`-=[]\\;',./\n\ttab\0null";

        var encrypted = svc.Encrypt(plaintext);
        var decrypted = svc.Decrypt(encrypted);

        Assert.Equal(plaintext, decrypted);
    }

    [Fact]
    public void Encrypt_CiphertextDiffersFromPlaintext()
    {
        var svc = CreateService();
        var plaintext = "secret-value";

        var encrypted = svc.Encrypt(plaintext);

        Assert.NotEqual(plaintext, encrypted);
    }

    [Fact]
    public void Encrypt_SamePlaintext_ProducesDifferentCiphertext()
    {
        var svc = CreateService();
        var plaintext = "same-input";

        var encrypted1 = svc.Encrypt(plaintext);
        var encrypted2 = svc.Encrypt(plaintext);

        Assert.NotEqual(encrypted1, encrypted2);

        Assert.Equal(plaintext, svc.Decrypt(encrypted1));
        Assert.Equal(plaintext, svc.Decrypt(encrypted2));
    }

    [Fact]
    public void Encrypt_ProducesThreePartFormat()
    {
        var svc = CreateService();
        var encrypted = svc.Encrypt("test");

        var parts = encrypted.Split(':');
        Assert.Equal(3, parts.Length);
    }

    [Fact]
    public void RotateKey_GeneratesNewKey()
    {
        var originalKey = RandomNumberGenerator.GetBytes(32);
        var svc = new EncryptionService(originalKey);

        var plaintext = "test-value";
        var encryptedBefore = svc.Encrypt(plaintext);

        var oldKey = svc.RotateKey();

        Assert.Equal(originalKey, oldKey);

        // New key can encrypt/decrypt
        var encryptedAfter = svc.Encrypt(plaintext);
        Assert.Equal(plaintext, svc.Decrypt(encryptedAfter));
    }

    [Fact]
    public void ReEncrypt_DecryptsWithOldKeyAndReEncryptsWithNew()
    {
        var oldKey = RandomNumberGenerator.GetBytes(32);
        var svc = new EncryptionService(oldKey);

        var plaintext = "secret-data";
        var encryptedWithOldKey = svc.Encrypt(plaintext);

        // Rotate to a new key
        var returnedOldKey = svc.RotateKey();

        // Re-encrypt with old key → new key
        var reEncrypted = svc.ReEncrypt(encryptedWithOldKey, returnedOldKey);

        // Should decrypt correctly with the new key
        var decrypted = svc.Decrypt(reEncrypted);
        Assert.Equal(plaintext, decrypted);
    }

    [Fact]
    public void RotateKey_OldCiphertext_FailsWithNewKey()
    {
        var originalKey = RandomNumberGenerator.GetBytes(32);
        var svc = new EncryptionService(originalKey);

        var encrypted = svc.Encrypt("secret");

        svc.RotateKey();

        // Attempting to decrypt old ciphertext with the new key should fail
        Assert.ThrowsAny<Exception>(() => svc.Decrypt(encrypted));
    }

    [Fact]
    public void RotateKey_WithInMemoryKey_DoesNotWriteToDisk()
    {
        var keyPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            ".ivy-command-center", ".vault-key");

        // Record the state before the test
        var existedBefore = File.Exists(keyPath);
        var contentBefore = existedBefore ? File.ReadAllText(keyPath) : null;

        var svc = CreateService(); // Uses internal constructor — no _keyPath

        svc.RotateKey();

        // The key file should not have been modified
        if (existedBefore)
        {
            Assert.Equal(contentBefore, File.ReadAllText(keyPath));
        }
        else
        {
            Assert.False(File.Exists(keyPath), "RotateKey() created a key file from an in-memory-only instance");
        }
    }
}
