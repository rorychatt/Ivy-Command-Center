using IvyCommandCenter.Models;

namespace Ivy.CommandCenter.Tests;

public class ScopedKeyTests
{
    [Fact]
    public void IsExpired_NoExpiresAt_ReturnsFalse()
    {
        var key = new ScopedKey { ExpiresAt = null };
        Assert.False(key.IsExpired);
    }

    [Fact]
    public void IsExpired_FutureDate_ReturnsFalse()
    {
        var key = new ScopedKey { ExpiresAt = DateTime.UtcNow.AddHours(1) };
        Assert.False(key.IsExpired);
    }

    [Fact]
    public void IsExpired_PastDate_ReturnsTrue()
    {
        var key = new ScopedKey { ExpiresAt = DateTime.UtcNow.AddHours(-1) };
        Assert.True(key.IsExpired);
    }

    [Fact]
    public void IsActive_NotRevokedNotExpired_ReturnsTrue()
    {
        var key = new ScopedKey { IsRevoked = false, ExpiresAt = DateTime.UtcNow.AddHours(1) };
        Assert.True(key.IsActive);
    }

    [Fact]
    public void IsActive_Revoked_ReturnsFalse()
    {
        var key = new ScopedKey { IsRevoked = true, ExpiresAt = DateTime.UtcNow.AddHours(1) };
        Assert.False(key.IsActive);
    }

    [Fact]
    public void IsActive_Expired_ReturnsFalse()
    {
        var key = new ScopedKey { IsRevoked = false, ExpiresAt = DateTime.UtcNow.AddHours(-1) };
        Assert.False(key.IsActive);
    }

    [Fact]
    public void IsActive_RevokedAndExpired_ReturnsFalse()
    {
        var key = new ScopedKey { IsRevoked = true, ExpiresAt = DateTime.UtcNow.AddHours(-1) };
        Assert.False(key.IsActive);
    }

    [Fact]
    public void IsActive_NoExpiry_NotRevoked_ReturnsTrue()
    {
        var key = new ScopedKey { IsRevoked = false, ExpiresAt = null };
        Assert.True(key.IsActive);
    }
}
