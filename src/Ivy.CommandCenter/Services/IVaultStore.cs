using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Services;

public interface IVaultStore
{
    VaultData Load();
    void Save(VaultData data);
    void RotateEncryptionKey();
}
