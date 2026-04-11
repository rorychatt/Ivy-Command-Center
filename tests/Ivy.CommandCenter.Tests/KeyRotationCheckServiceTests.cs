using Ivy.CommandCenter.Services;
using NSubstitute;
using Xunit;

namespace Ivy.CommandCenter.Tests;

public class KeyRotationCheckServiceTests
{
    [Fact]
    public void CheckAndRotate_PolicyDisabled_NoAction()
    {
        var encryption = Substitute.For<IEncryptionService>();
        var vault = Substitute.For<IKeyVaultService>();
        var policy = new KeyRotationPolicy { MaxAgeDays = 0, AutoRotate = false };

        KeyRotationCheckService.CheckAndRotate(encryption, vault, policy);

        vault.DidNotReceive().RotateEncryptionKey();
    }

    [Fact]
    public void CheckAndRotate_PolicyDisabled_LogsDisabledMessage()
    {
        var encryption = Substitute.For<IEncryptionService>();
        var vault = Substitute.For<IKeyVaultService>();
        var policy = new KeyRotationPolicy { MaxAgeDays = 0, AutoRotate = false };

        var output = new StringWriter();
        Console.SetOut(output);
        try
        {
            KeyRotationCheckService.CheckAndRotate(encryption, vault, policy);
        }
        finally
        {
            Console.SetOut(new StreamWriter(Console.OpenStandardOutput()) { AutoFlush = true });
        }

        var text = output.ToString();
        Assert.Contains("[Info] Running key rotation check...", text);
        Assert.Contains("[Info] Key rotation policy is disabled (MaxAgeDays=0). Skipping check.", text);
    }

    [Fact]
    public void CheckAndRotate_KeyFresh_LogsNoRotationNeeded()
    {
        var encryption = Substitute.For<IEncryptionService>();
        encryption.GetKeyAge().Returns(TimeSpan.FromDays(10));
        var vault = Substitute.For<IKeyVaultService>();
        var policy = new KeyRotationPolicy { MaxAgeDays = 90, AutoRotate = false };

        var output = new StringWriter();
        Console.SetOut(output);
        try
        {
            KeyRotationCheckService.CheckAndRotate(encryption, vault, policy);
        }
        finally
        {
            Console.SetOut(new StreamWriter(Console.OpenStandardOutput()) { AutoFlush = true });
        }

        var text = output.ToString();
        Assert.Contains("[Info] Running key rotation check...", text);
        Assert.Contains("No rotation needed.", text);
    }

    [Fact]
    public void CheckAndRotate_KeyFresh_NoAction()
    {
        var encryption = Substitute.For<IEncryptionService>();
        encryption.GetKeyAge().Returns(TimeSpan.FromDays(10));
        var vault = Substitute.For<IKeyVaultService>();
        var policy = new KeyRotationPolicy { MaxAgeDays = 90, AutoRotate = true };

        KeyRotationCheckService.CheckAndRotate(encryption, vault, policy);

        vault.DidNotReceive().RotateEncryptionKey();
    }

    [Fact]
    public void CheckAndRotate_KeyStale_AutoRotate_RotatesKey()
    {
        var encryption = Substitute.For<IEncryptionService>();
        encryption.GetKeyAge().Returns(TimeSpan.FromDays(100));
        var vault = Substitute.For<IKeyVaultService>();
        var policy = new KeyRotationPolicy { MaxAgeDays = 90, AutoRotate = true };

        KeyRotationCheckService.CheckAndRotate(encryption, vault, policy);

        vault.Received(1).RotateEncryptionKey();
    }

    [Fact]
    public void CheckAndRotate_KeyStale_NoAutoRotate_WarnsOnly()
    {
        var encryption = Substitute.For<IEncryptionService>();
        encryption.GetKeyAge().Returns(TimeSpan.FromDays(100));
        var vault = Substitute.For<IKeyVaultService>();
        var policy = new KeyRotationPolicy { MaxAgeDays = 90, AutoRotate = false };

        var output = new StringWriter();
        Console.SetOut(output);
        try
        {
            KeyRotationCheckService.CheckAndRotate(encryption, vault, policy);
        }
        finally
        {
            Console.SetOut(new StreamWriter(Console.OpenStandardOutput()) { AutoFlush = true });
        }

        vault.DidNotReceive().RotateEncryptionKey();
        Assert.Contains("[Warning]", output.ToString());
    }
}
