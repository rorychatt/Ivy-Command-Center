using System.Security.Cryptography;
using System.Text.Json;
using IvyCommandCenter.Models;

namespace IvyCommandCenter.Services;

public class KeyVaultService
{
    private static readonly string DefaultVaultDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        ".ivy-command-center");

    private static readonly string DefaultVaultPath = Path.Combine(DefaultVaultDir, "vault.json");

    private readonly EncryptionService _encryption;
    private readonly string _vaultDir;
    private readonly string _vaultPath;
    private VaultData _data;

    public KeyVaultService(EncryptionService encryption)
        : this(encryption, DefaultVaultDir, DefaultVaultPath)
    {
    }

    internal KeyVaultService(EncryptionService encryption, string vaultDir, string vaultPath)
    {
        _encryption = encryption;
        _vaultDir = vaultDir;
        _vaultPath = vaultPath;
        _data = Load();
        SeedDefaults();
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

    public void RotateEncryptionKey()
    {
        var oldKey = _encryption.RotateKey();

        foreach (var mk in _data.MasterKeys)
        {
            if (!string.IsNullOrEmpty(mk.EncryptedValue))
                mk.EncryptedValue = _encryption.ReEncrypt(mk.EncryptedValue, oldKey);
        }

        foreach (var sk in _data.ScopedKeys)
        {
            if (!string.IsNullOrEmpty(sk.EncryptedToken))
                sk.EncryptedToken = _encryption.ReEncrypt(sk.EncryptedToken, oldKey);
        }

        Save();
    }

    private static string GenerateToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        return "icc_" + Convert.ToBase64String(bytes).Replace("+", "-").Replace("/", "_").TrimEnd('=');
    }

    private VaultData Load()
    {
        if (!File.Exists(_vaultPath))
            return new VaultData();

        var json = File.ReadAllText(_vaultPath);
        var data = JsonSerializer.Deserialize<VaultData>(json) ?? new VaultData();

        // Extract legacy plaintext tokens from raw JSON for migration
        var legacyTokens = ExtractLegacyTokens(json);

        foreach (var mk in data.MasterKeys)
        {
            if (!string.IsNullOrEmpty(mk.EncryptedValue))
            {
                try
                {
                    mk.Value = _encryption.Decrypt(mk.EncryptedValue);
                }
                catch (AuthenticationTagMismatchException)
                {
                    mk.Value = ""; // Key mismatch — encrypted value unreadable
                }
            }
        }

        foreach (var sk in data.ScopedKeys)
        {
            if (!string.IsNullOrEmpty(sk.EncryptedToken))
            {
                try
                {
                    sk.Token = _encryption.Decrypt(sk.EncryptedToken);
                }
                catch (AuthenticationTagMismatchException)
                {
                    sk.Token = ""; // Key mismatch — encrypted token unreadable
                }
            }
            else if (legacyTokens.TryGetValue(sk.Id, out var legacyToken) && !string.IsNullOrEmpty(legacyToken))
            {
                sk.Token = legacyToken;
            }
        }

        return data;
    }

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

    private void Save()
    {
        foreach (var mk in _data.MasterKeys)
        {
            if (!string.IsNullOrEmpty(mk.Value))
                mk.EncryptedValue = _encryption.Encrypt(mk.Value);
        }

        foreach (var sk in _data.ScopedKeys)
        {
            if (!string.IsNullOrEmpty(sk.Token))
                sk.EncryptedToken = _encryption.Encrypt(sk.Token);
        }

        Directory.CreateDirectory(_vaultDir);
        var json = JsonSerializer.Serialize(_data, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(_vaultPath, json);
    }

    // --- User CRUD ---

    public List<User> GetUsers() => _data.Users;

    public User? GetUser(string id) => _data.Users.FirstOrDefault(u => u.Id == id);

    public void AddUser(User user)
    {
        _data.Users.Add(user);
        Save();
    }

    public void UpdateUser(User user)
    {
        var index = _data.Users.FindIndex(u => u.Id == user.Id);
        if (index >= 0)
        {
            _data.Users[index] = user;
            Save();
        }
    }

    public void DeleteUser(string id)
    {
        _data.Users.RemoveAll(u => u.Id == id);
        Save();
    }

    // --- Role CRUD ---

    public List<Role> GetRoles() => _data.Roles;

    public Role? GetRole(string id) => _data.Roles.FirstOrDefault(r => r.Id == id);

    public Role? GetRoleByName(string name) => _data.Roles.FirstOrDefault(r => r.Name == name);

    public void AddRole(Role role)
    {
        _data.Roles.Add(role);
        Save();
    }

    public void UpdateRole(Role role)
    {
        var index = _data.Roles.FindIndex(r => r.Id == role.Id);
        if (index >= 0)
        {
            _data.Roles[index] = role;
            Save();
        }
    }

    public void DeleteRole(string id)
    {
        var role = _data.Roles.FirstOrDefault(r => r.Id == id);
        if (role is null) return;

        // Cascade: remove role name from all users
        foreach (var user in _data.Users)
        {
            user.RoleNames.Remove(role.Name);
        }

        _data.Roles.RemoveAll(r => r.Id == id);
        Save();
    }

    private void SeedDefaults()
    {
        if (_data.Roles.Count == 0)
        {
            _data.Roles.Add(new Role
            {
                Name = "Admin",
                Description = "Full access to all resources",
                Permissions = [new RolePermission { ResourceId = "*", Actions = AllowedActions.All }],
                IsBuiltIn = true
            });
        }

        if (_data.Users.Count == 0)
        {
            _data.Users.Add(new User
            {
                Username = "admin",
                DisplayName = "Administrator",
                RoleNames = ["Admin"]
            });
        }

        Save();
    }

    private class VaultData
    {
        public List<MasterKey> MasterKeys { get; set; } = [];
        public List<Resource> Resources { get; set; } = [];
        public List<ScopedKey> ScopedKeys { get; set; } = [];
        public List<User> Users { get; set; } = [];
        public List<Role> Roles { get; set; } = [];
    }
}
