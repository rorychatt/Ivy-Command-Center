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
    public void NeedsSetup_ReturnsTrueWhenSetupNotCompleted()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);

        Assert.True(svc.NeedsSetup());
    }

    [Fact]
    public void NeedsSetup_ReturnsFalseAfterCompleteSetup()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);

        svc.CompleteSetup();

        Assert.False(svc.NeedsSetup());
    }

    [Fact]
    public void CompleteSetup_CallsSave()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);
        var countBefore = store.SaveCount;

        svc.CompleteSetup();

        Assert.True(store.SaveCount > countBefore);
    }

    [Fact]
    public void GetUser_Returns_Defensive_Copy()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);
        svc.AddUser(new User { Id = "u1", Username = "alice", DisplayName = "Alice" });

        var copy = svc.GetUser("u1")!;
        copy.DisplayName = "Mutated";
        copy.RoleNames.Add("Hacker");

        var original = svc.GetUser("u1")!;
        Assert.Equal("Alice", original.DisplayName);
        Assert.DoesNotContain("Hacker", original.RoleNames);
    }

    [Fact]
    public void GetMasterKey_Returns_Defensive_Copy()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);
        svc.AddMasterKey(new MasterKey { Id = "mk1", Name = "Key1", Provider = "AWS", Value = "secret" });

        var copy = svc.GetMasterKey("mk1")!;
        copy.Name = "Mutated";

        var original = svc.GetMasterKey("mk1")!;
        Assert.Equal("Key1", original.Name);
    }

    [Fact]
    public void GetRole_Returns_Defensive_Copy()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);
        svc.AddRole(new Role
        {
            Id = "r1",
            Name = "TestRole",
            Description = "Desc",
            Permissions = [new RolePermission { ResourceId = "res1", Actions = AllowedActions.Read }]
        });

        var copy = svc.GetRole("r1")!;
        copy.Name = "Mutated";
        copy.Permissions.Add(new RolePermission { ResourceId = "res2", Actions = AllowedActions.All });

        var original = svc.GetRole("r1")!;
        Assert.Equal("TestRole", original.Name);
        Assert.Single(original.Permissions);
    }

    [Fact]
    public void GetRoleByName_Returns_Defensive_Copy()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);
        svc.AddRole(new Role
        {
            Id = "r2",
            Name = "NamedRole",
            Description = "Desc",
            Permissions = [new RolePermission { ResourceId = "res1", Actions = AllowedActions.Read }]
        });

        var copy = svc.GetRoleByName("NamedRole")!;
        copy.Description = "Mutated";
        copy.Permissions.Add(new RolePermission { ResourceId = "res2", Actions = AllowedActions.All });

        var original = svc.GetRoleByName("NamedRole")!;
        Assert.Equal("Desc", original.Description);
        Assert.Single(original.Permissions);
    }

    [Fact]
    public void GetMasterKeyByName_Returns_Defensive_Copy()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);
        svc.AddMasterKey(new MasterKey { Id = "mk2", Name = "NamedKey", Provider = "AWS", Value = "secret" });

        var copy = svc.GetMasterKeyByName("NamedKey")!;
        copy.Name = "Mutated";

        var original = svc.GetMasterKeyByName("NamedKey")!;
        Assert.Equal("NamedKey", original.Name);
    }

    [Fact]
    public void GetResource_Returns_Defensive_Copy()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);
        svc.AddResource(new Resource { Id = "res1", MasterKeyId = "mk1", Name = "Res1", Path = "/test" });

        var copy = svc.GetResource("res1")!;
        copy.Name = "Mutated";

        var original = svc.GetResource("res1")!;
        Assert.Equal("Res1", original.Name);
    }

    [Fact]
    public void GetScopedKey_Returns_Defensive_Copy()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);
        var sk = new ScopedKey
        {
            Id = "sk1",
            MasterKeyId = "mk1",
            Label = "TestKey",
            Permissions = [new Permission { ResourceId = "res1", AllowedActions = AllowedActions.Read }]
        };
        svc.AddScopedKey(sk);

        var copy = svc.GetScopedKey("sk1")!;
        copy.Label = "Mutated";
        copy.Permissions.Add(new Permission { ResourceId = "res2", AllowedActions = AllowedActions.All });

        var original = svc.GetScopedKey("sk1")!;
        Assert.Equal("TestKey", original.Label);
        Assert.Single(original.Permissions);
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

    [Fact]
    public void GetScopedKeyByLabel_ExistingLabel_ReturnsKey()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);
        var sk = new ScopedKey { MasterKeyId = "mk1", Label = "MyKey" };
        svc.AddScopedKey(sk);

        var result = svc.GetScopedKeyByLabel("mykey");

        Assert.NotNull(result);
        Assert.Equal("MyKey", result.Label);
        Assert.Equal(sk.Id, result.Id);
    }

    [Fact]
    public void GetScopedKeyByLabel_NonExistentLabel_ReturnsNull()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);

        var result = svc.GetScopedKeyByLabel("doesnotexist");

        Assert.Null(result);
    }

    [Fact]
    public void GetScopedKey_AfterDelete_IndexRemainsConsistent()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);
        var mk = new MasterKey { Name = "MK", Provider = "Test", Value = "v" };
        svc.AddMasterKey(mk);

        var sk1 = new ScopedKey { MasterKeyId = mk.Id, Label = "Key1" };
        var sk2 = new ScopedKey { MasterKeyId = mk.Id, Label = "Key2" };
        var sk3 = new ScopedKey { MasterKeyId = mk.Id, Label = "Key3" };
        svc.AddScopedKey(sk1);
        svc.AddScopedKey(sk2);
        svc.AddScopedKey(sk3);

        svc.DeleteScopedKey(sk2.Id);

        Assert.NotNull(svc.GetScopedKey(sk1.Id));
        Assert.Null(svc.GetScopedKey(sk2.Id));
        Assert.NotNull(svc.GetScopedKey(sk3.Id));
        Assert.Equal("Key1", svc.GetScopedKey(sk1.Id)!.Label);
        Assert.Equal("Key3", svc.GetScopedKey(sk3.Id)!.Label);
    }

    [Fact]
    public void GetScopedKey_AfterBulkDeleteViaMasterKey_IndexRemainsConsistent()
    {
        var store = new MockVaultStore();
        var svc = CreateService(store);
        var mk1 = new MasterKey { Name = "MK1", Provider = "Test", Value = "v1" };
        var mk2 = new MasterKey { Name = "MK2", Provider = "Test", Value = "v2" };
        svc.AddMasterKey(mk1);
        svc.AddMasterKey(mk2);

        var sk1 = new ScopedKey { MasterKeyId = mk1.Id, Label = "SK-MK1-A" };
        var sk2 = new ScopedKey { MasterKeyId = mk1.Id, Label = "SK-MK1-B" };
        var sk3 = new ScopedKey { MasterKeyId = mk2.Id, Label = "SK-MK2-A" };
        var sk4 = new ScopedKey { MasterKeyId = mk2.Id, Label = "SK-MK2-B" };
        svc.AddScopedKey(sk1);
        svc.AddScopedKey(sk2);
        svc.AddScopedKey(sk3);
        svc.AddScopedKey(sk4);

        svc.DeleteMasterKey(mk1.Id);

        Assert.Null(svc.GetScopedKey(sk1.Id));
        Assert.Null(svc.GetScopedKey(sk2.Id));
        Assert.NotNull(svc.GetScopedKey(sk3.Id));
        Assert.NotNull(svc.GetScopedKey(sk4.Id));
        Assert.Equal("SK-MK2-A", svc.GetScopedKey(sk3.Id)!.Label);
        Assert.Equal("SK-MK2-B", svc.GetScopedKey(sk4.Id)!.Label);
    }
}
