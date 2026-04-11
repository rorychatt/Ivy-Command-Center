namespace Ivy.CommandCenter.Models;

public class PasswordPolicyOptions
{
    public int MinLength { get; set; } = 8;
    public bool RequireUppercase { get; set; } = false;
    public bool RequireLowercase { get; set; } = false;
    public bool RequireDigit { get; set; } = false;
    public bool RequireSpecialChar { get; set; } = false;
    public List<string> DisallowedPasswords { get; set; } = ["admin"];

    public string GetPolicySummary()
    {
        var parts = new List<string>();
        parts.Add($"at least {MinLength} characters");
        if (RequireUppercase) parts.Add("an uppercase letter");
        if (RequireLowercase) parts.Add("a lowercase letter");
        if (RequireDigit) parts.Add("a digit");
        if (RequireSpecialChar) parts.Add("a special character");
        if (DisallowedPasswords.Count > 0)
            parts.Add($"cannot be {string.Join(", ", DisallowedPasswords.Select(p => $"\"{p}\""))}");

        return $"Password requires: {string.Join(", ", parts)}.";
    }
}
