using System.Security.Cryptography;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;

namespace Ivy.CommandCenter.Tests;

public class KeyVaultServiceDuplicateIdTests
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
    public void AddMasterKey_DuplicateId_Throws()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var key = new MasterKey { Name = "Key1", Provider = "AWS", Value = "val" };
        svc.AddMasterKey(key);

        var duplicate = new MasterKey { Id = key.Id, Name = "Key2", Provider = "AWS", Value = "val2" };
        Assert.Throws<InvalidOperationException>(() => svc.AddMasterKey(duplicate));
    }

    [Fact]
    public void AddResource_DuplicateId_Throws()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var resource = new Resource { MasterKeyId = "mk1", Name = "Res1", Path = "/test" };
        svc.AddResource(resource);

        var duplicate = new Resource { Id = resource.Id, MasterKeyId = "mk1", Name = "Res2", Path = "/test2" };
        Assert.Throws<InvalidOperationException>(() => svc.AddResource(duplicate));
    }

    [Fact]
    public void AddScopedKey_DuplicateId_Throws()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var scopedKey = new ScopedKey { MasterKeyId = "mk1", Label = "SK1" };
        svc.AddScopedKey(scopedKey);

        var duplicate = new ScopedKey { Id = scopedKey.Id, MasterKeyId = "mk1", Label = "SK2" };
        Assert.Throws<InvalidOperationException>(() => svc.AddScopedKey(duplicate));
    }

    [Fact]
    public void AddUser_DuplicateId_Throws()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var user = new User { Username = "alice", DisplayName = "Alice" };
        svc.AddUser(user);

        var duplicate = new User { Id = user.Id, Username = "bob", DisplayName = "Bob" };
        Assert.Throws<InvalidOperationException>(() => svc.AddUser(duplicate));
    }

    [Fact]
    public void AddUser_DuplicateUsername_Throws()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        svc.AddUser(new User { Username = "alice", DisplayName = "Alice" });

        var duplicate = new User { Username = "Alice", DisplayName = "Alice2" };
        Assert.Throws<InvalidOperationException>(() => svc.AddUser(duplicate));
    }

    [Fact]
    public void AddRole_DuplicateId_Throws()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var role = new Role { Name = "Reader", Description = "Read-only" };
        svc.AddRole(role);

        var duplicate = new Role { Id = role.Id, Name = "Writer", Description = "Write access" };
        Assert.Throws<InvalidOperationException>(() => svc.AddRole(duplicate));
    }

    [Fact]
    public void AddRole_DuplicateName_Throws()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        svc.AddRole(new Role { Name = "Reader", Description = "Read-only" });

        var duplicate = new Role { Name = "reader", Description = "Another reader" };
        Assert.Throws<InvalidOperationException>(() => svc.AddRole(duplicate));
    }

    [Fact]
    public void GetRoleByName_CaseInsensitive_FindsRole()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);
        svc.AddRole(new Role { Name = "Reader", Description = "Read-only" });

        Assert.NotNull(svc.GetRoleByName("reader"));
        Assert.NotNull(svc.GetRoleByName("READER"));
        Assert.NotNull(svc.GetRoleByName("Reader"));
    }

    [Fact]
    public void GetUserByUsername_CaseInsensitive_FindsUser()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);
        svc.AddUser(new User { Id = "u1", Username = "TestUser" });

        Assert.NotNull(svc.GetUserByUsername("testuser"));
        Assert.NotNull(svc.GetUserByUsername("TESTUSER"));
        Assert.NotNull(svc.GetUserByUsername("TestUser"));
    }

    [Fact]
    public void GetMasterKeyByName_CaseInsensitive_FindsMasterKey()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);
        svc.AddMasterKey(new MasterKey { Name = "MyKey", Provider = "AWS", Value = "val1" });

        Assert.NotNull(svc.GetMasterKeyByName("mykey"));
        Assert.NotNull(svc.GetMasterKeyByName("MYKEY"));
        Assert.NotNull(svc.GetMasterKeyByName("MyKey"));
    }

    [Fact]
    public void GetMasterKeyByName_ReturnsNull_WhenNotFound()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        Assert.Null(svc.GetMasterKeyByName("NonExistent"));
    }

    [Fact]
    public void AddMasterKey_UniqueId_Succeeds()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        svc.AddMasterKey(new MasterKey { Name = "Key1", Provider = "AWS", Value = "val1" });
        svc.AddMasterKey(new MasterKey { Name = "Key2", Provider = "Azure", Value = "val2" });

        Assert.Equal(2, svc.GetMasterKeys().Count);
    }
}
