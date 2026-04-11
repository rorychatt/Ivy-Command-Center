using System.Security.Cryptography;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;

namespace Ivy.CommandCenter.Tests;

public class KeyVaultServiceWithMockStoreTests
{
    private static readonly EncryptionService DummyEncryption = new(RandomNumberGenerator.GetBytes(32));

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

        public void RotateEncryptionKey() { }
    }

    private static KeyVaultService CreateService(MockVaultStore store) =>
        new(store, new EncryptionService(RandomNumberGenerator.GetBytes(32)));

    [Fact]
    public void AddMasterKey_CallsSave()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);
        var initialSaveCount = store.SaveCount;

        svc.AddMasterKey(new MasterKey { Name = "Test", Provider = "AWS", Value = "val" });

        Assert.True(store.SaveCount > initialSaveCount);
    }

    [Fact]
    public void DeleteMasterKey_CallsSave()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);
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
        var svc = CreateService(store);
        var initialSaveCount = store.SaveCount;

        svc.AddResource(new Resource { MasterKeyId = "mk1", Name = "Res", Path = "/test" });

        Assert.True(store.SaveCount > initialSaveCount);
    }

    [Fact]
    public void AddScopedKey_GeneratesTokenAndCallsSave()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);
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
        var svc = CreateService(store);
        var initialSaveCount = store.SaveCount;

        svc.AddUser(new User { Username = "test", DisplayName = "Test" });

        Assert.True(store.SaveCount > initialSaveCount);
    }

    [Fact]
    public void AddRole_CallsSave()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);
        var initialSaveCount = store.SaveCount;

        svc.AddRole(new Role { Name = "TestRole", Description = "Test" });

        Assert.True(store.SaveCount > initialSaveCount);
    }

    [Fact]
    public void GetUsers_Returns_Snapshot_Not_Live_Reference()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);
        svc.AddUser(new User { Id = "u1", Username = "alice" });
        var snapshot = svc.GetUsers();
        var countBefore = snapshot.Count;

        svc.AddUser(new User { Id = "u2", Username = "bob" });

        Assert.Equal(countBefore, snapshot.Count);
    }

    [Fact]
    public void SeedDefaults_CreatesAdminRoleAndUser()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);

        Assert.Single(svc.GetRoles());
        Assert.Equal("Admin", svc.GetRoles()[0].Name);
        Assert.Single(svc.GetUsers());
        Assert.Equal("admin", svc.GetUsers()[0].Username);
    }

    [Fact]
    public void SeedDefaults_DoesNotDuplicate_WhenDefaultsAlreadyExist()
    {
        var store = new MockVaultStore
        {
            Data = new VaultData
            {
                Roles =
                [
                    new Role
                    {
                        Name = "Admin",
                        Description = "Full access to all resources",
                        Permissions = [new RolePermission { ResourceId = "*", Actions = AllowedActions.All }],
                        IsBuiltIn = true
                    }
                ],
                Users =
                [
                    new User
                    {
                        Username = "admin",
                        DisplayName = "Administrator",
                        RoleNames = ["Admin"]
                    }
                ]
            }
        };

        var svc = CreateService(store);

        Assert.Single(svc.GetRoles());
        Assert.Single(svc.GetUsers());
    }

    [Fact]
    public void UpdateScopedKey_ReplacesExistingAndSaves()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);
        var sk = new ScopedKey { MasterKeyId = "mk1", Label = "Original" };
        svc.AddScopedKey(sk);
        var countAfterAdd = store.SaveCount;

        var updated = svc.GetScopedKey(sk.Id)!;
        updated.Label = "Updated";
        svc.UpdateScopedKey(updated);

        Assert.True(store.SaveCount > countAfterAdd);
        Assert.Equal("Updated", svc.GetScopedKey(sk.Id)!.Label);
    }

    [Fact]
    public void UpdateScopedKey_ThrowsWhenNotFound()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);
        var sk = new ScopedKey { Id = "nonexistent", Label = "Test" };

        Assert.Throws<KeyNotFoundException>(() => svc.UpdateScopedKey(sk));
    }
}
