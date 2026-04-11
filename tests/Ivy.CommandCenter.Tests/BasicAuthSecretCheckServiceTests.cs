using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Ivy.CommandCenter.Services;
using Xunit;

namespace Ivy.CommandCenter.Tests;

public class BasicAuthSecretCheckServiceTests
{
    [Fact]
    public void Check_MissingSecrets_LogsWarnings()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection()
            .Build();

        var logger = new ListLogger<BasicAuthSecretCheckService>();
        var service = new BasicAuthSecretCheckService(logger);
        service.Check(config);

        Assert.Equal(2, logger.Entries.Count(e => e.Level == LogLevel.Warning));
        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Warning && e.Message.Contains("BasicAuth:JwtSecret"));
        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Warning && e.Message.Contains("BasicAuth:HashSecret"));
    }

    [Fact]
    public void Check_PlaceholderJwtSecret_LogsWarning()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["BasicAuth:JwtSecret"] = "0n/WhMNF6aYSpUz3HcPAoAF0lFYkKA4sLqwKakQFk8s=",
                ["BasicAuth:HashSecret"] = "dW5pcXVlLXNlY3JldC1mb3ItdGVzdGluZy1vbmx5LXZhbHVl"
            })
            .Build();

        var logger = new ListLogger<BasicAuthSecretCheckService>();
        var service = new BasicAuthSecretCheckService(logger);
        service.Check(config);

        Assert.Single(logger.Entries, e => e.Level == LogLevel.Warning);
        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Warning && e.Message.Contains("BasicAuth:JwtSecret") && e.Message.Contains("placeholder"));
    }

    [Fact]
    public void Check_PlaceholderHashSecret_LogsWarning()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["BasicAuth:JwtSecret"] = "dW5pcXVlLXNlY3JldC1mb3ItdGVzdGluZy1vbmx5LXZhbHVl",
                ["BasicAuth:HashSecret"] = "TRb+KdUlf0owAlEZlBL89EcG0zAFI8xhuwuJoIxEKTs="
            })
            .Build();

        var logger = new ListLogger<BasicAuthSecretCheckService>();
        var service = new BasicAuthSecretCheckService(logger);
        service.Check(config);

        Assert.Single(logger.Entries, e => e.Level == LogLevel.Warning);
        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Warning && e.Message.Contains("BasicAuth:HashSecret") && e.Message.Contains("placeholder"));
    }

    [Fact]
    public void Check_UniqueSecrets_NoWarnings()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["BasicAuth:JwtSecret"] = "dW5pcXVlLXNlY3JldC1mb3ItdGVzdGluZy1vbmx5LXZhbHVl",
                ["BasicAuth:HashSecret"] = "YW5vdGhlci11bmlxdWUtc2VjcmV0LXZhbHVlLWZvci10ZXN0"
            })
            .Build();

        var logger = new ListLogger<BasicAuthSecretCheckService>();
        var service = new BasicAuthSecretCheckService(logger);
        service.Check(config);

        Assert.DoesNotContain(logger.Entries, e => e.Level == LogLevel.Warning);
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
