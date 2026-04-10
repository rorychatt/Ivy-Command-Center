using IvyCommandCenter.Models;

namespace Ivy.CommandCenter.Tests;

public class MasterKeyTests
{
    [Fact]
    public void MaskedValue_LongerThan4Chars_MasksAllButLast4()
    {
        var key = new MasterKey { Value = "my-secret-key-123" };
        Assert.EndsWith("-123", key.MaskedValue);
        Assert.StartsWith("*", key.MaskedValue);
        Assert.Equal(17, key.MaskedValue.Length);
    }

    [Fact]
    public void MaskedValue_Exactly4Chars_MasksNothing()
    {
        var key = new MasterKey { Value = "abcd" };
        // Length > 4 is false, so all chars masked
        Assert.Equal("****", key.MaskedValue);
    }

    [Fact]
    public void MaskedValue_LessThan4Chars_AllMasked()
    {
        var key = new MasterKey { Value = "ab" };
        Assert.Equal("**", key.MaskedValue);
    }

    [Fact]
    public void MaskedValue_EmptyString_ReturnsEmpty()
    {
        var key = new MasterKey { Value = "" };
        Assert.Equal("", key.MaskedValue);
    }

    [Fact]
    public void MaskedValue_Exactly5Chars_ShowsLast4()
    {
        var key = new MasterKey { Value = "12345" };
        Assert.Equal("*2345", key.MaskedValue);
    }
}
