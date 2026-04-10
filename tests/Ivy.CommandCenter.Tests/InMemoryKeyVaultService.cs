using IvyCommandCenter.Models;
using IvyCommandCenter.Services;

namespace Ivy.CommandCenter.Tests;

public class InMemoryKeyVaultService : IKeyVaultService
{
    private readonly List<MasterKey> _masterKeys = [];
    private readonly List<Resource> _resources = [];
    private readonly List<ScopedKey> _scopedKeys = [];

    public List<MasterKey> GetMasterKeys() => _masterKeys;

    public MasterKey? GetMasterKey(string id) => _masterKeys.FirstOrDefault(k => k.Id == id);

    public void AddMasterKey(MasterKey key) => _masterKeys.Add(key);

    public void UpdateMasterKey(MasterKey key)
    {
        var index = _masterKeys.FindIndex(k => k.Id == key.Id);
        if (index >= 0) _masterKeys[index] = key;
    }

    public void DeleteMasterKey(string id)
    {
        _masterKeys.RemoveAll(k => k.Id == id);
        _resources.RemoveAll(r => r.MasterKeyId == id);
        _scopedKeys.RemoveAll(s => s.MasterKeyId == id);
    }

    public List<Resource> GetResources(string? masterKeyId = null) =>
        masterKeyId is null
            ? _resources
            : _resources.Where(r => r.MasterKeyId == masterKeyId).ToList();

    public Resource? GetResource(string id) => _resources.FirstOrDefault(r => r.Id == id);

    public void AddResource(Resource resource) => _resources.Add(resource);

    public void UpdateResource(Resource resource)
    {
        var index = _resources.FindIndex(r => r.Id == resource.Id);
        if (index >= 0) _resources[index] = resource;
    }

    public void DeleteResource(string id)
    {
        _resources.RemoveAll(r => r.Id == id);
        foreach (var sk in _scopedKeys)
            sk.Permissions.RemoveAll(p => p.ResourceId == id);
    }

    public List<ScopedKey> GetScopedKeys(string? masterKeyId = null) =>
        masterKeyId is null
            ? _scopedKeys
            : _scopedKeys.Where(s => s.MasterKeyId == masterKeyId).ToList();

    public ScopedKey? GetScopedKey(string id) => _scopedKeys.FirstOrDefault(s => s.Id == id);

    public void AddScopedKey(ScopedKey scopedKey)
    {
        if (string.IsNullOrEmpty(scopedKey.Token))
            scopedKey.Token = $"test_{Guid.NewGuid():N}"[..20];
        _scopedKeys.Add(scopedKey);
    }

    public void RevokeScopedKey(string id)
    {
        var key = _scopedKeys.FirstOrDefault(s => s.Id == id);
        if (key is not null) key.IsRevoked = true;
    }

    public void DeleteScopedKey(string id) => _scopedKeys.RemoveAll(s => s.Id == id);
}
