namespace Ivy.CommandCenter.Services;

public static class KeyRotationCheckService
{
    public static void CheckAndRotate(IEncryptionService encryption, IKeyVaultService vault, KeyRotationPolicy policy)
    {
        Console.WriteLine("[Info] Running key rotation check...");

        if (policy.MaxAgeDays <= 0)
        {
            Console.WriteLine("[Info] Key rotation policy is disabled (MaxAgeDays=0). Skipping check.");
            return;
        }

        var keyAge = encryption.GetKeyAge();

        if (keyAge.TotalDays < policy.MaxAgeDays)
        {
            Console.WriteLine($"[Info] Encryption key is {keyAge.TotalDays:F0} days old (policy: {policy.MaxAgeDays} days). No rotation needed.");
            return;
        }

        if (policy.AutoRotate)
        {
            vault.RotateEncryptionKey();
            Console.WriteLine($"[Info] Encryption key was {keyAge.TotalDays:F0} days old (policy: {policy.MaxAgeDays} days). Key has been automatically rotated.");
        }
        else
        {
            Console.WriteLine($"[Warning] Encryption key is {keyAge.TotalDays:F0} days old (policy: {policy.MaxAgeDays} days). Run key rotation to comply.");
        }
    }
}
