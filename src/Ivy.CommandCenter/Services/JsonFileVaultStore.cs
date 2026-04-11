using System.Text.Json;
using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Services;

public class JsonFileVaultStore : IVaultStore
{
    private static readonly string DefaultVaultDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        ".ivy-command-center");

    private static readonly string DefaultVaultPath = Path.Combine(DefaultVaultDir, "vault.json");

    private readonly object _lock = new();
    private readonly IEncryptionService _encryption;
    private readonly string _vaultDir;
    private readonly string _vaultPath;

    public JsonFileVaultStore(IEncryptionService encryption)
        : this(encryption, DefaultVaultDir, DefaultVaultPath)
    {
    }

    internal JsonFileVaultStore(IEncryptionService encryption, string vaultDir, string vaultPath)
    {
        _encryption = encryption;
        _vaultDir = vaultDir;
        _vaultPath = vaultPath;
    }

    public VaultData Load()
    {
        lock (_lock)
        {
            if (!File.Exists(_vaultPath))
                return new VaultData();

            var json = File.ReadAllText(_vaultPath);
            var data = JsonSerializer.Deserialize<VaultData>(json) ?? new VaultData();

            var legacyTokens = ExtractLegacyTokens(json);

            foreach (var mk in data.MasterKeys)
            {
                if (!string.IsNullOrEmpty(mk.EncryptedValue))
                    mk.Value = _encryption.Decrypt(mk.EncryptedValue);
            }

            foreach (var sk in data.ScopedKeys)
            {
                if (!string.IsNullOrEmpty(sk.EncryptedToken))
                {
                    sk.Token = _encryption.Decrypt(sk.EncryptedToken);
                }
                else if (legacyTokens.TryGetValue(sk.Id, out var legacyToken) && !string.IsNullOrEmpty(legacyToken))
                {
                    sk.Token = legacyToken;
                }
            }

            return data;
        }
    }

    public void Save(VaultData data)
    {
        lock (_lock)
        {
            foreach (var mk in data.MasterKeys)
            {
                if (!string.IsNullOrEmpty(mk.Value))
                    mk.EncryptedValue = _encryption.Encrypt(mk.Value);
            }

            foreach (var sk in data.ScopedKeys)
            {
                if (!string.IsNullOrEmpty(sk.Token))
                    sk.EncryptedToken = _encryption.Encrypt(sk.Token);
            }

            Directory.CreateDirectory(_vaultDir);
            var json = JsonSerializer.Serialize(data, new JsonSerializerOptions { WriteIndented = true });
            var tempPath = _vaultPath + ".tmp";
            File.WriteAllText(tempPath, json);
            File.Move(tempPath, _vaultPath, overwrite: true);
        }
    }

    public void RotateEncryptionKey() => _encryption.RotateKey();

    private static Dictionary<string, string> ExtractLegacyTokens(string json)
    {
        var result = new Dictionary<string, string>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("ScopedKeys", out var scopedKeys))
            {
                foreach (var sk in scopedKeys.EnumerateArray())
                {
                    if (sk.TryGetProperty("Id", out var idProp) &&
                        sk.TryGetProperty("Token", out var tokenProp))
                    {
                        var id = idProp.GetString();
                        var token = tokenProp.GetString();
                        if (id is not null && !string.IsNullOrEmpty(token))
                            result[id] = token;
                    }
                }
            }
        }
        catch
        {
            // If parsing fails, skip migration
        }
        return result;
    }
}
