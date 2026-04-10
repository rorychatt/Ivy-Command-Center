using IvyCommandCenter.Models;

namespace IvyCommandCenter.Services;

public interface IKeyVaultService
{
    List<MasterKey> GetMasterKeys();
    MasterKey? GetMasterKey(string id);
    void AddMasterKey(MasterKey key);
    void UpdateMasterKey(MasterKey key);
    void DeleteMasterKey(string id);
    List<Resource> GetResources(string? masterKeyId = null);
    Resource? GetResource(string id);
    void AddResource(Resource resource);
    void UpdateResource(Resource resource);
    void DeleteResource(string id);
    List<ScopedKey> GetScopedKeys(string? masterKeyId = null);
    ScopedKey? GetScopedKey(string id);
    void AddScopedKey(ScopedKey scopedKey);
    void RevokeScopedKey(string id);
    void DeleteScopedKey(string id);
}
