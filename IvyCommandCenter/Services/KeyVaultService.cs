using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using IvyCommandCenter.Models;

namespace IvyCommandCenter.Services;

public class KeyVaultService : IKeyVaultService
{
    private static readonly string VaultDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        ".ivy-command-center");

    private static readonly string VaultPath = Path.Combine(VaultDir, "vault.json");

    private VaultData _data;

    public KeyVaultService()
    {
        _data = Load();
    }

    public List<MasterKey> GetMasterKeys() => _data.MasterKeys;

    public MasterKey? GetMasterKey(string id) => _data.MasterKeys.FirstOrDefault(k => k.Id == id);

    public void AddMasterKey(MasterKey key)
    {
        _data.MasterKeys.Add(key);
        Save();
    }

    public void UpdateMasterKey(MasterKey key)
    {
        var index = _data.MasterKeys.FindIndex(k => k.Id == key.Id);
        if (index >= 0)
        {
            _data.MasterKeys[index] = key;
            Save();
        }
    }

    public void DeleteMasterKey(string id)
    {
        _data.MasterKeys.RemoveAll(k => k.Id == id);
        _data.Resources.RemoveAll(r => r.MasterKeyId == id);
        _data.ScopedKeys.RemoveAll(s => s.MasterKeyId == id);
        Save();
    }

    public List<Resource> GetResources(string? masterKeyId = null) =>
        masterKeyId is null
            ? _data.Resources
            : _data.Resources.Where(r => r.MasterKeyId == masterKeyId).ToList();

    public Resource? GetResource(string id) => _data.Resources.FirstOrDefault(r => r.Id == id);

    public void AddResource(Resource resource)
    {
        _data.Resources.Add(resource);
        Save();
    }

    public void UpdateResource(Resource resource)
    {
        var index = _data.Resources.FindIndex(r => r.Id == resource.Id);
        if (index >= 0)
        {
            _data.Resources[index] = resource;
            Save();
        }
    }

    public void DeleteResource(string id)
    {
        _data.Resources.RemoveAll(r => r.Id == id);
        foreach (var sk in _data.ScopedKeys)
        {
            sk.Permissions.RemoveAll(p => p.ResourceId == id);
        }
        Save();
    }

    public List<ScopedKey> GetScopedKeys(string? masterKeyId = null) =>
        masterKeyId is null
            ? _data.ScopedKeys
            : _data.ScopedKeys.Where(s => s.MasterKeyId == masterKeyId).ToList();

    public ScopedKey? GetScopedKey(string id) => _data.ScopedKeys.FirstOrDefault(s => s.Id == id);

    public void AddScopedKey(ScopedKey scopedKey)
    {
        scopedKey.Token = GenerateToken();
        _data.ScopedKeys.Add(scopedKey);
        Save();
    }

    public void RevokeScopedKey(string id)
    {
        var key = _data.ScopedKeys.FirstOrDefault(s => s.Id == id);
        if (key is not null)
        {
            key.IsRevoked = true;
            Save();
        }
    }

    public void DeleteScopedKey(string id)
    {
        _data.ScopedKeys.RemoveAll(s => s.Id == id);
        Save();
    }

    private static string GenerateToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        return "icc_" + Convert.ToBase64String(bytes).Replace("+", "-").Replace("/", "_").TrimEnd('=');
    }

    private VaultData Load()
    {
        if (!File.Exists(VaultPath))
            return new VaultData();

        var json = File.ReadAllText(VaultPath);
        return JsonSerializer.Deserialize<VaultData>(json) ?? new VaultData();
    }

    private void Save()
    {
        Directory.CreateDirectory(VaultDir);
        var json = JsonSerializer.Serialize(_data, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(VaultPath, json);
    }

    private class VaultData
    {
        public List<MasterKey> MasterKeys { get; set; } = [];
        public List<Resource> Resources { get; set; } = [];
        public List<ScopedKey> ScopedKeys { get; set; } = [];
    }
}
