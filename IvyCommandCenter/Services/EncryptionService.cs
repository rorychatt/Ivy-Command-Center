using System.Security.Cryptography;

namespace IvyCommandCenter.Services;

public class EncryptionService
{
    private static readonly string KeyDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        ".ivy-command-center");

    private static readonly string KeyPath = Path.Combine(KeyDir, ".vault-key");

    private byte[] _key;
    private readonly string? _keyPath;

    public EncryptionService()
    {
        _keyPath = KeyPath;
        _key = LoadOrCreateKey();
    }

    internal EncryptionService(byte[] key)
    {
        _key = key;
    }

    public string Encrypt(string plaintext)
    {
        if (string.IsNullOrEmpty(plaintext))
            return "";

        var nonce = new byte[12];
        RandomNumberGenerator.Fill(nonce);

        var plaintextBytes = System.Text.Encoding.UTF8.GetBytes(plaintext);
        var ciphertext = new byte[plaintextBytes.Length];
        var tag = new byte[16];

        using var aes = new AesGcm(_key, 16);
        aes.Encrypt(nonce, plaintextBytes, ciphertext, tag);

        return Convert.ToBase64String(nonce)
            + ":" + Convert.ToBase64String(ciphertext)
            + ":" + Convert.ToBase64String(tag);
    }

    public string Decrypt(string encrypted)
    {
        if (string.IsNullOrEmpty(encrypted))
            return "";

        var parts = encrypted.Split(':');
        if (parts.Length != 3)
            throw new FormatException("Invalid encrypted value format. Expected nonce:ciphertext:tag.");

        var nonce = Convert.FromBase64String(parts[0]);
        var ciphertext = Convert.FromBase64String(parts[1]);
        var tag = Convert.FromBase64String(parts[2]);

        var plaintext = new byte[ciphertext.Length];

        using var aes = new AesGcm(_key, 16);
        aes.Decrypt(nonce, ciphertext, tag, plaintext);

        return System.Text.Encoding.UTF8.GetString(plaintext);
    }

    public byte[] RotateKey()
    {
        var oldKey = _key;
        var newKey = RandomNumberGenerator.GetBytes(32);

        if (_keyPath is not null)
        {
            // Back up old key
            if (File.Exists(_keyPath))
            {
                var backupPath = _keyPath + ".bak";
                File.Copy(_keyPath, backupPath, overwrite: true);
                if (!OperatingSystem.IsWindows())
                    File.SetUnixFileMode(backupPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            // Write new key to disk
            Directory.CreateDirectory(Path.GetDirectoryName(_keyPath)!);
            File.WriteAllText(_keyPath, Convert.ToBase64String(newKey));
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(_keyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        _key = newKey;
        return oldKey;
    }

    public string ReEncrypt(string encryptedValue, byte[] oldKey)
    {
        if (string.IsNullOrEmpty(encryptedValue))
            return "";

        var parts = encryptedValue.Split(':');
        if (parts.Length != 3)
            throw new FormatException("Invalid encrypted value format. Expected nonce:ciphertext:tag.");

        var nonce = Convert.FromBase64String(parts[0]);
        var ciphertext = Convert.FromBase64String(parts[1]);
        var tag = Convert.FromBase64String(parts[2]);

        var plaintext = new byte[ciphertext.Length];
        using (var aes = new AesGcm(oldKey, 16))
        {
            aes.Decrypt(nonce, ciphertext, tag, plaintext);
        }

        var plaintextString = System.Text.Encoding.UTF8.GetString(plaintext);
        return Encrypt(plaintextString);
    }

    private static byte[] LoadOrCreateKey()
    {
        if (File.Exists(KeyPath))
        {
            return Convert.FromBase64String(File.ReadAllText(KeyPath).Trim());
        }

        var key = RandomNumberGenerator.GetBytes(32);
        Directory.CreateDirectory(KeyDir);
        File.WriteAllText(KeyPath, Convert.ToBase64String(key));

        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(KeyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        return key;
    }
}
