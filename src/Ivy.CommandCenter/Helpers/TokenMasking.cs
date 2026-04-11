namespace Ivy.CommandCenter.Helpers;

public enum MaskPosition { Prefix, Suffix }

public static class TokenMasking
{
    public static string Mask(string value, int visibleChars = 4, MaskPosition position = MaskPosition.Prefix)
    {
        if (string.IsNullOrEmpty(value)) return value ?? "";
        if (value.Length <= visibleChars) return new string('*', value.Length);

        return position switch
        {
            MaskPosition.Prefix => value[..visibleChars] + new string('*', value.Length - visibleChars),
            MaskPosition.Suffix => new string('*', value.Length - visibleChars) + value[^visibleChars..],
            _ => new string('*', value.Length)
        };
    }
}
