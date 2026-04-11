using System.Security.Cryptography;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;

namespace Ivy.CommandCenter.Tests;

public class KeyVaultServiceUserRoleIndexTests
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
    public void AddUser_GetUser_ReturnsCorrectUser()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var user = new User { Username = "alice", DisplayName = "Alice" };
        svc.AddUser(user);

        var result = svc.GetUser(user.Id);
        Assert.NotNull(result);
        Assert.Equal("alice", result.Username);
        Assert.Equal("Alice", result.DisplayName);
    }

    [Fact]
    public void DeleteUser_GetUser_ReturnsNull()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var user = new User { Username = "alice", DisplayName = "Alice" };
        svc.AddUser(user);
        svc.DeleteUser(user.Id);

        Assert.Null(svc.GetUser(user.Id));
    }

    [Fact]
    public void UpdateUser_IndexRemains_Consistent()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var user1 = new User { Username = "alice", DisplayName = "Alice" };
        var user2 = new User { Username = "bob", DisplayName = "Bob" };
        var user3 = new User { Username = "charlie", DisplayName = "Charlie" };
        svc.AddUser(user1);
        svc.AddUser(user2);
        svc.AddUser(user3);

        svc.UpdateUser(user2 with { DisplayName = "Bob Updated" });

        Assert.NotNull(svc.GetUser(user1.Id));
        Assert.Equal("Alice", svc.GetUser(user1.Id)!.DisplayName);
        Assert.NotNull(svc.GetUser(user2.Id));
        Assert.Equal("Bob Updated", svc.GetUser(user2.Id)!.DisplayName);
        Assert.NotNull(svc.GetUser(user3.Id));
        Assert.Equal("Charlie", svc.GetUser(user3.Id)!.DisplayName);
    }

    [Fact]
    public void AddRole_GetRole_ReturnsCorrectRole()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var role = new Role { Name = "Editor", Description = "Can edit" };
        svc.AddRole(role);

        var result = svc.GetRole(role.Id);
        Assert.NotNull(result);
        Assert.Equal("Editor", result.Name);
        Assert.Equal("Can edit", result.Description);
    }

    [Fact]
    public void DeleteRole_GetRole_ReturnsNull()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var role = new Role { Name = "Editor", Description = "Can edit" };
        svc.AddRole(role);
        svc.DeleteRole(role.Id);

        Assert.Null(svc.GetRole(role.Id));
    }

    [Fact]
    public void UpdateRole_IndexRemains_Consistent()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var role1 = new Role { Name = "Reader", Description = "Read-only" };
        var role2 = new Role { Name = "Editor", Description = "Can edit" };
        var role3 = new Role { Name = "Manager", Description = "Can manage" };
        svc.AddRole(role1);
        svc.AddRole(role2);
        svc.AddRole(role3);

        svc.UpdateRole(role2 with { Description = "Editor Updated" });

        Assert.NotNull(svc.GetRole(role1.Id));
        Assert.Equal("Read-only", svc.GetRole(role1.Id)!.Description);
        Assert.NotNull(svc.GetRole(role2.Id));
        Assert.Equal("Editor Updated", svc.GetRole(role2.Id)!.Description);
        Assert.NotNull(svc.GetRole(role3.Id));
        Assert.Equal("Can manage", svc.GetRole(role3.Id)!.Description);
    }

    [Fact]
    public void DeleteRole_CascadesUserRoleRemoval_IndexConsistent()
    {
        var store = new MockVaultStore();
        var svc = new KeyVaultService(store, DummyEncryption);

        var role = new Role { Name = "Editor", Description = "Can edit" };
        svc.AddRole(role);

        var user = new User { Username = "alice", DisplayName = "Alice", RoleNames = ["Admin", "Editor"] };
        svc.AddUser(user);

        svc.DeleteRole(role.Id);

        Assert.Null(svc.GetRole(role.Id));
        var updatedUser = svc.GetUser(user.Id);
        Assert.NotNull(updatedUser);
        Assert.DoesNotContain("Editor", updatedUser.RoleNames);
        Assert.Contains("Admin", updatedUser.RoleNames);
    }
}
