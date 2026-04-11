using System.Security.Cryptography;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;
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
    public async Task RotateEncryptionKeyAsync_ConcurrentReads_NoCorruption()
    {
        var store = new InMemoryVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        // Seed several master keys and scoped keys
        for (var i = 0; i < 10; i++)
        {
            svc.AddMasterKey(new MasterKey { Name = $"MK-{i}", Value = $"secret-{i}" });
        }

        var masterKeyIds = svc.GetMasterKeys().Select(k => k.Id).ToList();
        foreach (var mkId in masterKeyIds)
        {
            svc.AddScopedKey(new ScopedKey { MasterKeyId = mkId, Label = $"Scope-{mkId}" });
        }

        using var cts = new CancellationTokenSource();
        var exceptions = new System.Collections.Concurrent.ConcurrentBag<Exception>();

        // Start concurrent reads in a tight loop
        var readTask = Task.Run(() =>
        {
            while (!cts.Token.IsCancellationRequested)
            {
                try
                {
                    var keys = svc.GetMasterKeys();
                    Assert.NotNull(keys);
                    var scoped = svc.GetScopedKeys();
                    Assert.NotNull(scoped);
                }
                catch (Exception ex)
                {
                    exceptions.Add(ex);
                }
            }
        });

        // Run rotation
        await svc.RotateEncryptionKeyAsync();

        // Stop the reader
        cts.Cancel();
        await readTask;

        // No exceptions during concurrent access
        Assert.Empty(exceptions);

        // All keys are still readable after rotation
        var finalMasterKeys = svc.GetMasterKeys();
        Assert.Equal(10, finalMasterKeys.Count);

        var finalScopedKeys = svc.GetScopedKeys();
        Assert.Equal(10, finalScopedKeys.Count);
    }

    [Fact]
    public void GetMasterKeys_ReturnsDefensiveCopy()
    {
        var store = new InMemoryVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        svc.AddMasterKey(new MasterKey { Name = "Original", Value = "v1" });

        var snapshot = svc.GetMasterKeys();
        var countBefore = snapshot.Count;

        svc.AddMasterKey(new MasterKey { Name = "Second", Value = "v2" });

        Assert.Equal(countBefore, snapshot.Count);
    }
}
