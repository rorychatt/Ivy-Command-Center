namespace Ivy.CommandCenter.Models;

public class PasswordPolicyOptions
{
    public int MinLength { get; set; } = 8;
    public bool RequireUppercase { get; set; } = false;
    public bool RequireLowercase { get; set; } = false;
    public bool RequireDigit { get; set; } = false;
    public bool RequireSpecialChar { get; set; } = false;
    public List<string> DisallowedPasswords { get; set; } = ["admin"];
}
