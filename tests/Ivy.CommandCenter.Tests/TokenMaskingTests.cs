using Ivy.CommandCenter.Helpers;
using Xunit;

namespace Ivy.CommandCenter.Tests;

public class TokenMaskingTests
{
    [Fact]
    public void Mask_Prefix_LongerThanVisible_ShowsFirstNChars()
    {
        var result = TokenMasking.Mask("icc_abc123xyz", 4, MaskPosition.Prefix);
        Assert.Equal("icc_*********", result);
    }

    [Fact]
    public void Mask_Suffix_LongerThanVisible_ShowsLastNChars()
    {
        var result = TokenMasking.Mask("sk-very-secret", 4, MaskPosition.Suffix);
        Assert.Equal("**********cret", result);
    }

    [Fact]
    public void Mask_ShorterOrEqualToVisible_AllAsterisks()
    {
        var result = TokenMasking.Mask("ab", 4, MaskPosition.Prefix);
        Assert.Equal("**", result);
    }

    [Fact]
    public void Mask_Empty_ReturnsEmpty()
    {
        var result = TokenMasking.Mask("", 4, MaskPosition.Prefix);
        Assert.Equal("", result);
    }

    [Fact]
    public void Mask_Null_ReturnsEmpty()
    {
        var result = TokenMasking.Mask(null!, 4, MaskPosition.Prefix);
        Assert.Equal("", result);
    }

    [Fact]
    public void Mask_CustomVisibleChars()
    {
        var result = TokenMasking.Mask("abcdefgh", 6, MaskPosition.Prefix);
        Assert.Equal("abcdef**", result);
    }

    [Fact]
    public void Mask_VisibleCharsZero_ReturnsFullyMasked()
    {
        var result = TokenMasking.Mask("secret-token", 0, MaskPosition.Prefix);
        Assert.Equal("************", result);
    }

    [Fact]
    public void Mask_VisibleCharsZero_Suffix_ReturnsFullyMasked()
    {
        var result = TokenMasking.Mask("secret-token", 0, MaskPosition.Suffix);
        Assert.Equal("************", result);
    }
}
