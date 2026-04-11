using System.Security.Cryptography;
using IvyCommandCenter.Models;

namespace IvyCommandCenter.Services;

public class KeyVaultService : IKeyVaultService
{
    private readonly IVaultStore _store;
    private readonly EncryptionService _encryption;
    private VaultData _data;

    public KeyVaultService(IVaultStore store, EncryptionService encryption)
    {
        _store = store;
        _encryption = encryption;
        _data = _store.Load();
        SeedDefaults();
    }

    internal KeyVaultService(EncryptionService encryption, string vaultDir, string vaultPath)
        : this(new JsonFileVaultStore(encryption, vaultDir, vaultPath), encryption)
    {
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

    public async Task RotateEncryptionKeyAsync(IProgress<string>? progress = null)
    {
        var oldKey = _encryption.RotateKey();
        progress?.Report("Encryption key rotated. Re-encrypting vault entries...");

        var masterKeys = _data.MasterKeys.ToList();
        var scopedKeys = _data.ScopedKeys.ToList();
        var total = masterKeys.Count(k => !string.IsNullOrEmpty(k.EncryptedValue))
                  + scopedKeys.Count(k => !string.IsNullOrEmpty(k.EncryptedToken));
        var count = 0;

        await Task.Run(() =>
        {
            foreach (var key in masterKeys)
            {
                if (!string.IsNullOrEmpty(key.EncryptedValue))
                {
                    key.EncryptedValue = _encryption.ReEncrypt(key.EncryptedValue, oldKey);
                    count++;
                    progress?.Report($"Re-encrypted {count}/{total} entries...");
                }
            }
            foreach (var key in scopedKeys)
            {
                if (!string.IsNullOrEmpty(key.EncryptedToken))
                {
                    key.EncryptedToken = _encryption.ReEncrypt(key.EncryptedToken, oldKey);
                    count++;
                    progress?.Report($"Re-encrypted {count}/{total} entries...");
                }
            }
        });

        Save();
        progress?.Report($"Done. {count} entries re-encrypted successfully.");
    }

    private static string GenerateToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        return "icc_" + Convert.ToBase64String(bytes).Replace("+", "-").Replace("/", "_").TrimEnd('=');
    }

    private void Save()
    {
        _store.Save(_data);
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
}
