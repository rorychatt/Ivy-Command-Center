namespace IvyCommandCenter.Services;

public static class KeyRotationCheckService
{
    public static void CheckAndRotate(IEncryptionService encryption, IKeyVaultService vault, KeyRotationPolicy policy)
    {
        if (policy.MaxAgeDays <= 0)
            return;

        var keyAge = encryption.GetKeyAge();

        if (keyAge.TotalDays < policy.MaxAgeDays)
            return;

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
