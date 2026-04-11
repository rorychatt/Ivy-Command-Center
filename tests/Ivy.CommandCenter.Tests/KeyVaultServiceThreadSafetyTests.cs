using System.Security.Cryptography;
using IvyCommandCenter.Models;
using IvyCommandCenter.Services;
using Xunit;

namespace Ivy.CommandCenter.Tests;

public class KeyVaultServiceThreadSafetyTests
{
    private static readonly EncryptionService DummyEncryption = new(RandomNumberGenerator.GetBytes(32));

    private class InMemoryVaultStore : IVaultStore
    {
        private readonly object _lock = new();
        public VaultData Data { get; set; } = new();

        public VaultData Load() => Data;

        public void Save(VaultData data)
        {
            lock (_lock) { Data = data; }
        }

        public void RotateEncryptionKey() { }
    }

    [Fact]
    public async Task ConcurrentAddMasterKeys_DoesNotThrow()
    {
        var store = new InMemoryVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);
        const int taskCount = 50;

        var tasks = Enumerable.Range(0, taskCount).Select(i => Task.Run(() =>
        {
            svc.AddMasterKey(new MasterKey { Name = $"Key-{i}", Value = $"val-{i}" });
        })).ToArray();

        await Task.WhenAll(tasks);

        var keys = svc.GetMasterKeys();
        Assert.Equal(taskCount, keys.Count);
    }

    [Fact]
    public async Task ConcurrentReadWhileWrite_DoesNotThrow()
    {
        var store = new InMemoryVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);
        const int iterations = 100;

        var writeTask = Task.Run(() =>
        {
            for (var i = 0; i < iterations; i++)
            {
                svc.AddMasterKey(new MasterKey { Name = $"Key-{i}", Value = $"val-{i}" });
            }
        });

        var readTask = Task.Run(() =>
        {
            for (var i = 0; i < iterations; i++)
            {
                var keys = svc.GetMasterKeys();
                Assert.NotNull(keys);
            }
        });

        await Task.WhenAll(writeTask, readTask);
    }

    [Fact]
    public void GetMasterKeys_ReturnsDefensiveCopy()
    {
        var store = new InMemoryVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        svc.AddMasterKey(new MasterKey { Name = "Original", Value = "v1" });

        var list = (List<MasterKey>)svc.GetMasterKeys();
        list.Add(new MasterKey { Name = "Injected", Value = "hack" });

        var actual = svc.GetMasterKeys();
        Assert.Single(actual);
        Assert.Equal("Original", actual[0].Name);
    }
}
