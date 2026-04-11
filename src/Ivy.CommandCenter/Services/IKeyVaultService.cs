using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Services;

public interface IKeyVaultService
{
    // MasterKey CRUD
    IReadOnlyList<MasterKey> GetMasterKeys();
    MasterKey? GetMasterKey(string id);
    MasterKey? GetMasterKeyByName(string name);
    void AddMasterKey(MasterKey key);
    void UpdateMasterKey(MasterKey key);
    void DeleteMasterKey(string id);

    // Resource CRUD
    IReadOnlyList<Resource> GetResources(string? masterKeyId = null);
    Resource? GetResource(string id);
    void AddResource(Resource resource);
    void UpdateResource(Resource resource);
    void DeleteResource(string id);

    // ScopedKey CRUD
    IReadOnlyList<ScopedKey> GetScopedKeys(string? masterKeyId = null);
    ScopedKey? GetScopedKey(string id);
    ScopedKey? GetScopedKeyByToken(string token);
    ScopedKey? GetScopedKeyByLabel(string label);
    void AddScopedKey(ScopedKey scopedKey);
    void UpdateScopedKey(ScopedKey scopedKey);
    void RevokeScopedKey(string id);
    void DeleteScopedKey(string id);

    // Credential detection
    bool IsUsingDefaultCredentials();

    // Setup wizard
    bool NeedsSetup();
    void CompleteSetup();

    // Encryption
    void RotateEncryptionKey();
    Task RotateEncryptionKeyAsync(IProgress<string>? progress = null);

    // User CRUD
    IReadOnlyList<User> GetUsers();
    User? GetUser(string id);
    User? GetUserByUsername(string username);
    void AddUser(User user);
    void UpdateUser(User user);
    void DeleteUser(string id);

    // Role CRUD
    IReadOnlyList<Role> GetRoles();
    Role? GetRole(string id);
    Role? GetRoleByName(string name);
    void AddRole(Role role);
    void UpdateRole(Role role);
    void DeleteRole(string id);
}
