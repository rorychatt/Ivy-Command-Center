using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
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

        var service = new KeyRotationCheckService(NullLogger<KeyRotationCheckService>.Instance);
        service.CheckAndRotate(encryption, vault, policy);

        vault.DidNotReceive().RotateEncryptionKey();
    }

    [Fact]
    public void CheckAndRotate_PolicyDisabled_LogsDisabledMessage()
    {
        var encryption = Substitute.For<IEncryptionService>();
        var vault = Substitute.For<IKeyVaultService>();
        var policy = new KeyRotationPolicy { MaxAgeDays = 0, AutoRotate = false };

        var logger = new ListLogger<KeyRotationCheckService>();
        var service = new KeyRotationCheckService(logger);
        service.CheckAndRotate(encryption, vault, policy);

        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Information && e.Message.Contains("Running key rotation check..."));
        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Information && e.Message.Contains("Key rotation policy is disabled"));
    }

    [Fact]
    public void CheckAndRotate_KeyFresh_LogsNoRotationNeeded()
    {
        var encryption = Substitute.For<IEncryptionService>();
        encryption.GetKeyAge().Returns(TimeSpan.FromDays(10));
        var vault = Substitute.For<IKeyVaultService>();
        var policy = new KeyRotationPolicy { MaxAgeDays = 90, AutoRotate = false };

        var logger = new ListLogger<KeyRotationCheckService>();
        var service = new KeyRotationCheckService(logger);
        service.CheckAndRotate(encryption, vault, policy);

        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Information && e.Message.Contains("Running key rotation check..."));
        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Information && e.Message.Contains("No rotation needed."));
    }

    [Fact]
    public void CheckAndRotate_KeyFresh_NoAction()
    {
        var encryption = Substitute.For<IEncryptionService>();
        encryption.GetKeyAge().Returns(TimeSpan.FromDays(10));
        var vault = Substitute.For<IKeyVaultService>();
        var policy = new KeyRotationPolicy { MaxAgeDays = 90, AutoRotate = true };

        var service = new KeyRotationCheckService(NullLogger<KeyRotationCheckService>.Instance);
        service.CheckAndRotate(encryption, vault, policy);

        vault.DidNotReceive().RotateEncryptionKey();
    }

    [Fact]
    public void CheckAndRotate_KeyStale_AutoRotate_RotatesKey()
    {
        var encryption = Substitute.For<IEncryptionService>();
        encryption.GetKeyAge().Returns(TimeSpan.FromDays(100));
        var vault = Substitute.For<IKeyVaultService>();
        var policy = new KeyRotationPolicy { MaxAgeDays = 90, AutoRotate = true };

        var service = new KeyRotationCheckService(NullLogger<KeyRotationCheckService>.Instance);
        service.CheckAndRotate(encryption, vault, policy);

        vault.Received(1).RotateEncryptionKey();
    }

    [Fact]
    public void CheckAndRotate_KeyStale_NoAutoRotate_WarnsOnly()
    {
        var encryption = Substitute.For<IEncryptionService>();
        encryption.GetKeyAge().Returns(TimeSpan.FromDays(100));
        var vault = Substitute.For<IKeyVaultService>();
        var policy = new KeyRotationPolicy { MaxAgeDays = 90, AutoRotate = false };

        var logger = new ListLogger<KeyRotationCheckService>();
        var service = new KeyRotationCheckService(logger);
        service.CheckAndRotate(encryption, vault, policy);

        vault.DidNotReceive().RotateEncryptionKey();
        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Warning && e.Message.Contains("Run key rotation to comply"));
    }

    private class ListLogger<T> : ILogger<T>
    {
        public List<LogEntry> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            Entries.Add(new LogEntry(logLevel, formatter(state, exception)));
        }
    }

    private record LogEntry(LogLevel Level, string Message);
}
