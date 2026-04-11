using System.Security.Cryptography;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;

namespace Ivy.CommandCenter.Tests;

public class KeyVaultServiceNameIndexTests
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
    public void GetUserByUsername_AfterAdd_ReturnsUser()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        svc.AddUser(new User { Username = "alice", DisplayName = "Alice" });

        var result = svc.GetUserByUsername("alice");
        Assert.NotNull(result);
        Assert.Equal("alice", result.Username);
    }

    [Fact]
    public void GetUserByUsername_CaseInsensitive_AfterIndex()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        svc.AddUser(new User { Username = "Alice", DisplayName = "Alice" });

        Assert.NotNull(svc.GetUserByUsername("alice"));
        Assert.NotNull(svc.GetUserByUsername("ALICE"));
    }

    [Fact]
    public void GetUserByUsername_AfterDelete_ReturnsNull()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var user = new User { Username = "alice", DisplayName = "Alice" };
        svc.AddUser(user);
        svc.DeleteUser(user.Id);

        Assert.Null(svc.GetUserByUsername("alice"));
    }

    [Fact]
    public void GetRoleByName_AfterAdd_ReturnsRole()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        svc.AddRole(new Role { Name = "Editor", Description = "Edit access" });

        var result = svc.GetRoleByName("Editor");
        Assert.NotNull(result);
        Assert.Equal("Editor", result.Name);
    }

    [Fact]
    public void GetRoleByName_CaseInsensitive_AfterIndex()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        svc.AddRole(new Role { Name = "Editor", Description = "Edit access" });

        Assert.NotNull(svc.GetRoleByName("editor"));
        Assert.NotNull(svc.GetRoleByName("EDITOR"));
    }

    [Fact]
    public void GetRoleByName_AfterDelete_ReturnsNull()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var role = new Role { Name = "Editor", Description = "Edit access" };
        svc.AddRole(role);
        svc.DeleteRole(role.Id);

        Assert.Null(svc.GetRoleByName("Editor"));
    }

    [Fact]
    public void AddUser_DuplicateUsername_UsesIndex()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        svc.AddUser(new User { Username = "alice", DisplayName = "Alice" });

        Assert.Throws<InvalidOperationException>(() =>
            svc.AddUser(new User { Username = "ALICE", DisplayName = "Alice2" }));
    }

    [Fact]
    public void AddRole_DuplicateName_UsesIndex()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        svc.AddRole(new Role { Name = "Editor", Description = "Edit access" });

        Assert.Throws<InvalidOperationException>(() =>
            svc.AddRole(new Role { Name = "EDITOR", Description = "Another editor" }));
    }
}
