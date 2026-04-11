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
}
