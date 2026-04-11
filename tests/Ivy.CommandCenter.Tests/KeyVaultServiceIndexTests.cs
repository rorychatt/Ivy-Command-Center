using System.Security.Cryptography;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;

namespace Ivy.CommandCenter.Tests;

public class KeyVaultServiceIndexTests
{
    private static readonly EncryptionService DummyEncryption = new(RandomNumberGenerator.GetBytes(32));

    private class MockVaultStore : IVaultStore
    {
        public VaultData Data { get; set; } = new();

        public VaultData Load() => Data;

        public void Save(VaultData data)
        {
            Data = data;
        }

        public void RotateEncryptionKey() { }
    }

    [Fact]
    public void GetMasterKey_AfterAdd_ReturnsById()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var key = new MasterKey { Name = "TestKey", Provider = "AWS", Value = "secret" };
        svc.AddMasterKey(key);

        var result = svc.GetMasterKey(key.Id);
        Assert.NotNull(result);
        Assert.Equal(key.Id, result.Id);
        Assert.Equal("TestKey", result.Name);
    }

    [Fact]
    public void DeleteMasterKey_ThenGet_ReturnsNull()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var key = new MasterKey { Name = "TestKey", Provider = "AWS", Value = "secret" };
        svc.AddMasterKey(key);
        svc.DeleteMasterKey(key.Id);

        Assert.Null(svc.GetMasterKey(key.Id));
    }

    [Fact]
    public void UpdateMasterKey_IndexRemainsConsistent()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var key = new MasterKey { Name = "TestKey", Provider = "AWS", Value = "secret" };
        svc.AddMasterKey(key);

        var updated = key with { Name = "UpdatedKey" };
        svc.UpdateMasterKey(updated);

        var result = svc.GetMasterKey(key.Id);
        Assert.NotNull(result);
        Assert.Equal("UpdatedKey", result.Name);
    }

    [Fact]
    public void GetResource_AfterAdd_ReturnsById()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var resource = new Resource { MasterKeyId = "mk1", Name = "TestRes", Path = "/test" };
        svc.AddResource(resource);

        var result = svc.GetResource(resource.Id);
        Assert.NotNull(result);
        Assert.Equal(resource.Id, result.Id);
        Assert.Equal("TestRes", result.Name);
    }

    [Fact]
    public void DeleteResource_ThenGet_ReturnsNull()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var resource = new Resource { MasterKeyId = "mk1", Name = "TestRes", Path = "/test" };
        svc.AddResource(resource);
        svc.DeleteResource(resource.Id);

        Assert.Null(svc.GetResource(resource.Id));
    }

    [Fact]
    public void UpdateResource_IndexRemainsConsistent()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var resource = new Resource { MasterKeyId = "mk1", Name = "TestRes", Path = "/test" };
        svc.AddResource(resource);

        var updated = resource with { Name = "UpdatedRes" };
        svc.UpdateResource(updated);

        var result = svc.GetResource(resource.Id);
        Assert.NotNull(result);
        Assert.Equal("UpdatedRes", result.Name);
    }

    [Fact]
    public void DeleteMasterKey_CascadeDelete_ResourceIndexRebuilt()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var masterKey = new MasterKey { Name = "TestKey", Provider = "AWS", Value = "secret" };
        svc.AddMasterKey(masterKey);

        var resource = new Resource { MasterKeyId = masterKey.Id, Name = "TestRes", Path = "/test" };
        svc.AddResource(resource);

        svc.DeleteMasterKey(masterKey.Id);

        Assert.Null(svc.GetMasterKey(masterKey.Id));
        Assert.Null(svc.GetResource(resource.Id));
    }
}
