using IvyCommandCenter.Models;
using Xunit;

namespace Ivy.CommandCenter.Tests;

public class ScopedKeyModelTests
{
    [Fact]
    public void IsActive_NotRevokedNotExpired_ReturnsTrue()
    {
        var key = new ScopedKey
        {
            IsRevoked = false,
            ExpiresAt = DateTime.UtcNow.AddDays(1)
        };

        Assert.True(key.IsActive);
    }

    [Fact]
    public void IsActive_Revoked_ReturnsFalse()
    {
        var key = new ScopedKey
        {
            IsRevoked = true,
            ExpiresAt = DateTime.UtcNow.AddDays(1)
        };

        Assert.False(key.IsActive);
    }

    [Fact]
    public void IsActive_Expired_ReturnsFalse()
    {
        var key = new ScopedKey
        {
            IsRevoked = false,
            ExpiresAt = DateTime.UtcNow.AddDays(-1)
        };

        Assert.False(key.IsActive);
    }

    [Fact]
    public void IsActive_NoExpiry_ReturnsTrue()
    {
        var key = new ScopedKey
        {
            IsRevoked = false,
            ExpiresAt = null
        };

        Assert.True(key.IsActive);
    }

    [Fact]
    public void IsExpired_FutureDate_ReturnsFalse()
    {
        var key = new ScopedKey
        {
            ExpiresAt = DateTime.UtcNow.AddDays(1)
        };

        Assert.False(key.IsExpired);
    }

    [Fact]
    public void IsExpired_NullDate_ReturnsFalse()
    {
        var key = new ScopedKey
        {
            ExpiresAt = null
        };

        Assert.False(key.IsExpired);
    }
}
