using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;

namespace Ivy.CommandCenter.Tests;

internal class MockVaultStore : IVaultStore
{
    public VaultData Data { get; set; } = new();
    public int SaveCount { get; private set; }

    public VaultData Load() => Data;

    public void Save(VaultData data)
    {
        Data = data;
        SaveCount++;
    }

    public void RotateEncryptionKey() { }
}
