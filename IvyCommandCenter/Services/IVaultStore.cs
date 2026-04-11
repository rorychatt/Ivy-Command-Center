using IvyCommandCenter.Models;

namespace IvyCommandCenter.Services;

public interface IVaultStore
{
    VaultData Load();
    void Save(VaultData data);
    void RotateEncryptionKey();
}

public class VaultData
{
    public List<MasterKey> MasterKeys { get; set; } = [];
    public List<Resource> Resources { get; set; } = [];
    public List<ScopedKey> ScopedKeys { get; set; } = [];
    public List<User> Users { get; set; } = [];
    public List<Role> Roles { get; set; } = [];
}
