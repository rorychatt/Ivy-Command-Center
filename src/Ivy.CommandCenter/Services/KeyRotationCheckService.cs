using Microsoft.Extensions.Logging;

namespace Ivy.CommandCenter.Services;

public class KeyRotationCheckService
{
    private readonly ILogger<KeyRotationCheckService> _logger;

    public KeyRotationCheckService(ILogger<KeyRotationCheckService> logger)
    {
        _logger = logger;
    }

    public void CheckAndRotate(IEncryptionService encryption, IKeyVaultService vault, KeyRotationPolicy policy)
    {
        _logger.LogInformation("Running key rotation check...");

        if (policy.MaxAgeDays <= 0)
        {
            _logger.LogInformation("Key rotation policy is disabled (MaxAgeDays=0). Skipping check.");
            return;
        }

        var keyAge = encryption.GetKeyAge();

        if (keyAge.TotalDays < policy.MaxAgeDays)
        {
            _logger.LogInformation("Encryption key is {KeyAgeDays} days old (policy: {MaxAgeDays} days). No rotation needed.",
                (int)keyAge.TotalDays, policy.MaxAgeDays);
            return;
        }

        if (policy.AutoRotate)
        {
            vault.RotateEncryptionKey();
            _logger.LogInformation("Encryption key was {KeyAgeDays} days old (policy: {MaxAgeDays} days). Key has been automatically rotated.",
                (int)keyAge.TotalDays, policy.MaxAgeDays);
        }
        else
        {
            _logger.LogWarning("Encryption key is {KeyAgeDays} days old (policy: {MaxAgeDays} days). Run key rotation to comply.",
                (int)keyAge.TotalDays, policy.MaxAgeDays);
        }
    }
}
