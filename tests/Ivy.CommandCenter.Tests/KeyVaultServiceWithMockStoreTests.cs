using IvyCommandCenter.Models;
using IvyCommandCenter.Services;
using Xunit;

namespace Ivy.CommandCenter.Tests;

public class KeyVaultServiceWithMockStoreTests
{
    private class MockVaultStore : IVaultStore
    {
        public VaultData Data { get; set; } = new();
        public int SaveCount { get; private set; }

        public VaultData Load() => Data;

        public void Save(VaultData data)
        {
            Data = data;
            SaveCount++;
        }
    }

    [Fact]
    public void AddMasterKey_CallsSave()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, new EncryptionService(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)));
        var initialSaveCount = store.SaveCount;

        svc.AddMasterKey(new MasterKey { Name = "Test", Provider = "AWS", Value = "val" });

        Assert.True(store.SaveCount > initialSaveCount);
    }

    [Fact]
    public void DeleteMasterKey_CallsSave()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, new EncryptionService(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)));
        var key = new MasterKey { Name = "Test", Provider = "AWS", Value = "val" };
        svc.AddMasterKey(key);
        var countAfterAdd = store.SaveCount;

        svc.DeleteMasterKey(key.Id);

        Assert.True(store.SaveCount > countAfterAdd);
    }

    [Fact]
    public void AddResource_CallsSave()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, new EncryptionService(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)));
        var initialSaveCount = store.SaveCount;

        svc.AddResource(new Resource { MasterKeyId = "mk1", Name = "Res", Path = "/test" });

        Assert.True(store.SaveCount > initialSaveCount);
    }

    [Fact]
    public void AddScopedKey_GeneratesTokenAndCallsSave()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, new EncryptionService(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)));
        var initialSaveCount = store.SaveCount;

        var sk = new ScopedKey { MasterKeyId = "mk1", Label = "Test" };
        svc.AddScopedKey(sk);

        Assert.True(store.SaveCount > initialSaveCount);
        Assert.StartsWith("icc_", svc.GetScopedKey(sk.Id)!.Token);
    }

    [Fact]
    public void AddUser_CallsSave()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, new EncryptionService(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)));
        var initialSaveCount = store.SaveCount;

        svc.AddUser(new User { Username = "test", DisplayName = "Test" });

        Assert.True(store.SaveCount > initialSaveCount);
    }

    [Fact]
    public void AddRole_CallsSave()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, new EncryptionService(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)));
        var initialSaveCount = store.SaveCount;

        svc.AddRole(new Role { Name = "TestRole", Description = "Test" });

        Assert.True(store.SaveCount > initialSaveCount);
    }

    [Fact]
    public void SeedDefaults_CreatesAdminRoleAndUser()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, new EncryptionService(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)));

        Assert.Single(svc.GetRoles());
        Assert.Equal("Admin", svc.GetRoles()[0].Name);
        Assert.Single(svc.GetUsers());
        Assert.Equal("admin", svc.GetUsers()[0].Username);
    }
}
