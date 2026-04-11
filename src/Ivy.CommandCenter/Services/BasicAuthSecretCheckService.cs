using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace Ivy.CommandCenter.Services;

public class BasicAuthSecretCheckService
{
    private static readonly HashSet<string> KnownPlaceholderSecrets = new(StringComparer.Ordinal)
    {
        "0n/WhMNF6aYSpUz3HcPAoAF0lFYkKA4sLqwKakQFk8s=",
        "TRb+KdUlf0owAlEZlBL89EcG0zAFI8xhuwuJoIxEKTs="
    };

    private readonly ILogger<BasicAuthSecretCheckService> _logger;

    public BasicAuthSecretCheckService(ILogger<BasicAuthSecretCheckService> logger)
    {
        _logger = logger;
    }

    public void Check(IConfiguration configuration)
    {
        CheckSecret(configuration, "BasicAuth:JwtSecret", "JWT signing");
        CheckSecret(configuration, "BasicAuth:HashSecret", "password hash pepper");
    }

    private void CheckSecret(IConfiguration configuration, string key, string purpose)
    {
        var value = configuration[key];

        if (string.IsNullOrEmpty(value))
        {
            _logger.LogWarning("{Key} is not configured. {Purpose} is using an insecure default.", key, purpose);
            return;
        }

        if (KnownPlaceholderSecrets.Contains(value))
        {
            _logger.LogWarning("{Key} is set to a known example/placeholder value. Replace it with a unique secret for production use.", key);
        }
    }
}
