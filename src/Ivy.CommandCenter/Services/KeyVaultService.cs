using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Services;

public class KeyVaultService : IKeyVaultService
{
    private readonly IVaultStore _store;
    private readonly IEncryptionService _encryption;
    private readonly ILogger<KeyVaultService>? _logger;
    private VaultData _data;
    private readonly object _lock = new();
    private Dictionary<string, int> _scopedKeyIdIndex = new();
    private Dictionary<string, int> _scopedKeyTokenIndex = new();
    private Dictionary<string, int> _scopedKeyLabelIndex = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, int> _masterKeyIdIndex = new();
    private Dictionary<string, int> _resourceIdIndex = new();
    private Dictionary<string, int> _userIdIndex = new();
    private Dictionary<string, int> _roleIdIndex = new();
    private Dictionary<string, int> _usernameIndex = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, int> _roleNameIndex = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, int> _masterKeyNameIndex = new(StringComparer.OrdinalIgnoreCase);

    public KeyVaultService(IVaultStore store, IEncryptionService encryption, ILogger<KeyVaultService>? logger = null)
    {
        _store = store;
        _encryption = encryption;
        _logger = logger;
        _data = _store.Load();
        RebuildMasterKeyIdIndex();
        RebuildMasterKeyNameIndex();
        RebuildResourceIdIndex();
        RebuildScopedKeyIndexes();
        RebuildUserIdIndex();
        RebuildRoleIdIndex();
        RebuildUsernameIndex();
        RebuildRoleNameIndex();
        SeedDefaults();
        RebuildMasterKeyIdIndex();
        RebuildMasterKeyNameIndex();
        RebuildResourceIdIndex();
        RebuildUserIdIndex();
        RebuildRoleIdIndex();
        RebuildUsernameIndex();
        RebuildRoleNameIndex();
    }

    internal KeyVaultService(IEncryptionService encryption, string vaultDir, string vaultPath, ILogger<KeyVaultService>? logger = null)
        : this(new JsonFileVaultStore(encryption, NullLogger<JsonFileVaultStore>.Instance, vaultDir, vaultPath), encryption, logger)
    {
    }

    public IReadOnlyList<MasterKey> GetMasterKeys()
    {
        lock (_lock) { return _data.MasterKeys.ToList(); }
    }

    public MasterKey? GetMasterKey(string id)
    {
        lock (_lock)
        {
            if (!_masterKeyIdIndex.TryGetValue(id, out var idx))
                return null;
            return _data.MasterKeys[idx] with { };
        }
    }

    public MasterKey? GetMasterKeyByName(string name)
    {
        lock (_lock)
        {
            if (!_masterKeyNameIndex.TryGetValue(name, out var idx))
                return null;
            return _data.MasterKeys[idx] with { };
        }
    }

    public void AddMasterKey(MasterKey key)
    {
        lock (_lock)
        {
            if (_masterKeyIdIndex.ContainsKey(key.Id))
                throw new InvalidOperationException($"A master key with ID '{key.Id}' already exists.");
            if (_masterKeyNameIndex.ContainsKey(key.Name))
                throw new InvalidOperationException($"A master key with name '{key.Name}' already exists.");
            _data.MasterKeys.Add(key);
            _masterKeyIdIndex[key.Id] = _data.MasterKeys.Count - 1;
            _masterKeyNameIndex[key.Name] = _data.MasterKeys.Count - 1;
            Save();
        }
    }

    public void UpdateMasterKey(MasterKey key)
    {
        lock (_lock)
        {
            if (!_masterKeyIdIndex.TryGetValue(key.Id, out var idx))
                return;
            var oldName = _data.MasterKeys[idx].Name;
            _data.MasterKeys[idx] = key;
            if (!oldName.Equals(key.Name, StringComparison.OrdinalIgnoreCase))
                _masterKeyNameIndex.Remove(oldName);
            _masterKeyNameIndex[key.Name] = idx;
            Save();
        }
    }

    public void DeleteMasterKey(string id)
    {
        lock (_lock)
        {
            if (_masterKeyIdIndex.TryGetValue(id, out var idx))
            {
                _data.MasterKeys.RemoveAt(idx);
                RebuildMasterKeyIdIndex();
                RebuildMasterKeyNameIndex();
            }
            _data.Resources.RemoveAll(r => r.MasterKeyId == id);
            RebuildResourceIdIndex();
            _data.ScopedKeys.RemoveAll(s => s.MasterKeyId == id);
            RebuildScopedKeyIndexes();
            Save();
        }
    }

    public IReadOnlyList<Resource> GetResources(string? masterKeyId = null)
    {
        lock (_lock)
        {
            return masterKeyId is null
                ? _data.Resources.ToList()
                : _data.Resources.Where(r => r.MasterKeyId == masterKeyId).ToList();
        }
    }

    public Resource? GetResource(string id)
    {
        lock (_lock)
        {
            if (!_resourceIdIndex.TryGetValue(id, out var idx))
                return null;
            return _data.Resources[idx] with { };
        }
    }

    public void AddResource(Resource resource)
    {
        lock (_lock)
        {
            if (_resourceIdIndex.ContainsKey(resource.Id))
                throw new InvalidOperationException($"A resource with ID '{resource.Id}' already exists.");
            _data.Resources.Add(resource);
            _resourceIdIndex[resource.Id] = _data.Resources.Count - 1;
            Save();
        }
    }

    public void UpdateResource(Resource resource)
    {
        lock (_lock)
        {
            if (!_resourceIdIndex.TryGetValue(resource.Id, out var idx))
                return;
            _data.Resources[idx] = resource;
            Save();
        }
    }

    public void DeleteResource(string id)
    {
        lock (_lock)
        {
            if (_resourceIdIndex.TryGetValue(id, out var idx))
            {
                _data.Resources.RemoveAt(idx);
                RebuildResourceIdIndex();
            }
            foreach (var sk in _data.ScopedKeys)
            {
                sk.Permissions.RemoveAll(p => p.ResourceId == id);
            }
            Save();
        }
    }

    public IReadOnlyList<ScopedKey> GetScopedKeys(string? masterKeyId = null)
    {
        lock (_lock)
        {
            return masterKeyId is null
                ? _data.ScopedKeys.ToList()
                : _data.ScopedKeys.Where(s => s.MasterKeyId == masterKeyId).ToList();
        }
    }

    public ScopedKey? GetScopedKey(string id)
    {
        lock (_lock)
        {
            if (!_scopedKeyIdIndex.TryGetValue(id, out var idx))
                return null;
            var key = _data.ScopedKeys[idx];
            return key with { Permissions = key.Permissions.Select(p => p with { }).ToList() };
        }
    }

    public ScopedKey? GetScopedKeyByToken(string token)
    {
        lock (_lock)
        {
            if (!_scopedKeyTokenIndex.TryGetValue(token, out var idx))
                return null;
            var key = _data.ScopedKeys[idx];
            return key with { Permissions = key.Permissions.Select(p => p with { }).ToList() };
        }
    }

    public ScopedKey? GetScopedKeyByLabel(string label)
    {
        lock (_lock)
        {
            if (!_scopedKeyLabelIndex.TryGetValue(label, out var idx))
                return null;
            var key = _data.ScopedKeys[idx];
            return key with { Permissions = key.Permissions.Select(p => p with { }).ToList() };
        }
    }

    public void AddScopedKey(ScopedKey scopedKey)
    {
        lock (_lock)
        {
            if (_scopedKeyIdIndex.ContainsKey(scopedKey.Id))
                throw new InvalidOperationException($"A scoped key with ID '{scopedKey.Id}' already exists.");
            scopedKey.Token = GenerateToken();
            _data.ScopedKeys.Add(scopedKey);
            _scopedKeyIdIndex[scopedKey.Id] = _data.ScopedKeys.Count - 1;
            _scopedKeyTokenIndex[scopedKey.Token] = _data.ScopedKeys.Count - 1;
            if (!string.IsNullOrEmpty(scopedKey.Label))
                _scopedKeyLabelIndex[scopedKey.Label] = _data.ScopedKeys.Count - 1;
            Save();
        }
    }

    public void UpdateScopedKey(ScopedKey scopedKey)
    {
        lock (_lock)
        {
            if (!_scopedKeyIdIndex.TryGetValue(scopedKey.Id, out var index))
                throw new KeyNotFoundException($"Scoped key with ID '{scopedKey.Id}' not found.");
            var old = _data.ScopedKeys[index];
            if (!string.IsNullOrEmpty(old.Label))
                _scopedKeyLabelIndex.Remove(old.Label);
            _data.ScopedKeys[index] = scopedKey;
            if (!string.IsNullOrEmpty(scopedKey.Label))
                _scopedKeyLabelIndex[scopedKey.Label] = index;
            Save();
        }
    }

    public void RevokeScopedKey(string id)
    {
        lock (_lock)
        {
            if (!_scopedKeyIdIndex.TryGetValue(id, out var index))
                return;
            var key = _data.ScopedKeys[index];
            _data.ScopedKeys[index] = key with { IsRevoked = true };
            Save();
        }
    }

    public void DeleteScopedKey(string id)
    {
        lock (_lock)
        {
            if (_scopedKeyIdIndex.TryGetValue(id, out var idx))
            {
                _data.ScopedKeys.RemoveAt(idx);
                RebuildScopedKeyIndexes();
            }
            Save();
        }
    }

    public bool IsUsingDefaultCredentials()
    {
        return _data.Users.Count == 1
            && _data.Users[0].Username == "admin"
            && _data.Users[0].DisplayName == "Administrator";
    }

    public bool NeedsSetup()
    {
        lock (_lock) { return !_data.SetupCompleted; }
    }

    public void CompleteSetup()
    {
        lock (_lock)
        {
            _data.SetupCompleted = true;
            Save();
        }
    }

    public void RotateEncryptionKey()
    {
        lock (_lock)
        {
            _store.RotateEncryptionKey();
            Save();
        }
    }

    public async Task RotateEncryptionKeyAsync(IProgress<string>? progress = null)
    {
        var oldKey = _encryption.RotateKey();
        progress?.Report("Encryption key rotated. Re-encrypting vault entries...");

        await Task.Run(() =>
        {
            lock (_lock)
            {
                var masterKeys = _data.MasterKeys.ToList();
                var scopedKeys = _data.ScopedKeys.ToList();
                var total = masterKeys.Count(k => !string.IsNullOrEmpty(k.EncryptedValue))
                          + scopedKeys.Count(k => !string.IsNullOrEmpty(k.EncryptedToken));
                var count = 0;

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

                Save();
            }
        });

        progress?.Report($"Done. Re-encryption completed successfully.");
    }

    private static string GenerateToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        return "icc_" + Convert.ToBase64String(bytes).Replace("+", "-").Replace("/", "_").TrimEnd('=');
    }

    private void RebuildScopedKeyIndexes()
    {
        _scopedKeyIdIndex.Clear();
        _scopedKeyTokenIndex.Clear();
        _scopedKeyLabelIndex.Clear();
        for (var i = 0; i < _data.ScopedKeys.Count; i++)
        {
            var sk = _data.ScopedKeys[i];
            _scopedKeyIdIndex[sk.Id] = i;
            if (!string.IsNullOrEmpty(sk.Token))
                _scopedKeyTokenIndex[sk.Token] = i;
            if (!string.IsNullOrEmpty(sk.Label))
                _scopedKeyLabelIndex[sk.Label] = i;
        }
    }

    private void RebuildMasterKeyIdIndex()
    {
        _masterKeyIdIndex.Clear();
        for (var i = 0; i < _data.MasterKeys.Count; i++)
            _masterKeyIdIndex[_data.MasterKeys[i].Id] = i;
    }

    private void RebuildMasterKeyNameIndex()
    {
        _masterKeyNameIndex.Clear();
        for (var i = 0; i < _data.MasterKeys.Count; i++)
            _masterKeyNameIndex[_data.MasterKeys[i].Name] = i;
    }

    private void RebuildResourceIdIndex()
    {
        _resourceIdIndex.Clear();
        for (var i = 0; i < _data.Resources.Count; i++)
            _resourceIdIndex[_data.Resources[i].Id] = i;
    }

    private void RebuildUserIdIndex()
    {
        _userIdIndex.Clear();
        for (var i = 0; i < _data.Users.Count; i++)
            _userIdIndex[_data.Users[i].Id] = i;
    }

    private void RebuildRoleIdIndex()
    {
        _roleIdIndex.Clear();
        for (var i = 0; i < _data.Roles.Count; i++)
            _roleIdIndex[_data.Roles[i].Id] = i;
    }

    private void RebuildUsernameIndex()
    {
        _usernameIndex.Clear();
        for (var i = 0; i < _data.Users.Count; i++)
            _usernameIndex[_data.Users[i].Username] = i;
    }

    private void RebuildRoleNameIndex()
    {
        _roleNameIndex.Clear();
        for (var i = 0; i < _data.Roles.Count; i++)
            _roleNameIndex[_data.Roles[i].Name] = i;
    }

    private void Save()
    {
        _store.Save(_data);
    }

    // --- User CRUD ---

    public IReadOnlyList<User> GetUsers()
    {
        lock (_lock) { return _data.Users.ToList(); }
    }

    public User? GetUser(string id)
    {
        lock (_lock)
        {
            if (!_userIdIndex.TryGetValue(id, out var idx))
                return null;
            var user = _data.Users[idx];
            return user with { RoleNames = [.. user.RoleNames] };
        }
    }

    public User? GetUserByUsername(string username)
    {
        lock (_lock)
        {
            return _usernameIndex.TryGetValue(username, out var idx) ? _data.Users[idx] : null;
        }
    }

    public void AddUser(User user)
    {
        lock (_lock)
        {
            if (_userIdIndex.ContainsKey(user.Id))
                throw new InvalidOperationException($"A user with ID '{user.Id}' already exists.");
            if (_usernameIndex.ContainsKey(user.Username))
                throw new InvalidOperationException($"A user with username '{user.Username}' already exists.");
            _data.Users.Add(user);
            _userIdIndex[user.Id] = _data.Users.Count - 1;
            _usernameIndex[user.Username] = _data.Users.Count - 1;
            Save();
        }
    }

    public void UpdateUser(User user)
    {
        lock (_lock)
        {
            if (!_userIdIndex.TryGetValue(user.Id, out var index))
                return;
            var old = _data.Users[index];
            _data.Users[index] = user;
            if (!old.Username.Equals(user.Username, StringComparison.OrdinalIgnoreCase))
                RebuildUsernameIndex();
            Save();
        }
    }

    public void DeleteUser(string id)
    {
        lock (_lock)
        {
            if (_userIdIndex.TryGetValue(id, out var idx))
            {
                _data.Users.RemoveAt(idx);
                RebuildUserIdIndex();
                RebuildUsernameIndex();
            }
            Save();
        }
    }

    // --- Role CRUD ---

    public IReadOnlyList<Role> GetRoles()
    {
        lock (_lock) { return _data.Roles.ToList(); }
    }

    public Role? GetRole(string id)
    {
        lock (_lock)
        {
            if (!_roleIdIndex.TryGetValue(id, out var idx))
                return null;
            var role = _data.Roles[idx];
            return role with { Permissions = role.Permissions.Select(p => p with { }).ToList() };
        }
    }

    public Role? GetRoleByName(string name)
    {
        lock (_lock)
        {
            if (!_roleNameIndex.TryGetValue(name, out var idx)) return null;
            var role = _data.Roles[idx];
            return role with { Permissions = role.Permissions.Select(p => p with { }).ToList() };
        }
    }

    public void AddRole(Role role)
    {
        lock (_lock)
        {
            if (_roleIdIndex.ContainsKey(role.Id))
                throw new InvalidOperationException($"A role with ID '{role.Id}' already exists.");
            if (_roleNameIndex.ContainsKey(role.Name))
                throw new InvalidOperationException($"A role with name '{role.Name}' already exists.");
            _data.Roles.Add(role);
            _roleIdIndex[role.Id] = _data.Roles.Count - 1;
            _roleNameIndex[role.Name] = _data.Roles.Count - 1;
            Save();
        }
    }

    public void UpdateRole(Role role)
    {
        lock (_lock)
        {
            if (!_roleIdIndex.TryGetValue(role.Id, out var index))
                return;
            var old = _data.Roles[index];
            _data.Roles[index] = role;
            if (!old.Name.Equals(role.Name, StringComparison.OrdinalIgnoreCase))
                RebuildRoleNameIndex();
            Save();
        }
    }

    public void DeleteRole(string id)
    {
        lock (_lock)
        {
            if (!_roleIdIndex.TryGetValue(id, out var idx))
                return;

            var role = _data.Roles[idx];
            foreach (var user in _data.Users)
            {
                user.RoleNames.Remove(role.Name);
            }

            _data.Roles.RemoveAt(idx);
            RebuildRoleIdIndex();
            RebuildRoleNameIndex();
            Save();
        }
    }

    private void SeedDefaults()
    {
        try
        {
            AddRole(new Role
            {
                Name = "Admin",
                Description = "Full access to all resources",
                Permissions = [new RolePermission { ResourceId = "*", Actions = AllowedActions.All }],
                IsBuiltIn = true
            });
        }
        catch (InvalidOperationException)
        {
            _logger?.LogDebug("Default role 'Admin' already exists, skipping seed");
        }

        try
        {
            AddUser(new User
            {
                Username = "admin",
                DisplayName = "Administrator",
                RoleNames = ["Admin"]
            });
        }
        catch (InvalidOperationException)
        {
            _logger?.LogDebug("Default user 'admin' already exists, skipping seed");
        }
    }
}
