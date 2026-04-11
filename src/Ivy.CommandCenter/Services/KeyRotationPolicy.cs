namespace Ivy.CommandCenter.Services;

public class KeyRotationPolicy
{
    public int MaxAgeDays { get; set; } = 0; // 0 = disabled
    public bool AutoRotate { get; set; } = false; // false = prompt only
}
