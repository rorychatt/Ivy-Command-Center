using IvyCommandCenter.Models;

namespace IvyCommandCenter.Services;

public interface IVaultStore
{
    VaultData Load();
    void Save(VaultData data);
    void RotateEncryptionKey();
}
