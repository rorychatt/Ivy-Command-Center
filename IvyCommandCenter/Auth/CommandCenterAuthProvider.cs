using Ivy;
using Ivy.Core;
using Ivy.CommandCenter.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;

namespace IvyCommandCenter.Auth;

public class CommandCenterAuthProvider(IConfiguration configuration, IUserService userService)
    : BasicAuthTokenHandler(configuration), IAuthProvider
{
    public Task<AuthToken?> LoginAsync(IAuthSession authSession, string email, string password, CancellationToken cancellationToken)
    {
        if (!userService.VerifyPassword(email, password))
            return Task.FromResult<AuthToken?>(null);

        var now = DateTimeOffset.UtcNow;
        var authToken = CreateToken(email, now, now.ToUnixTimeSeconds());
        return Task.FromResult<AuthToken?>(authToken);
    }

    public Task LogoutAsync(IAuthSession authSession, CancellationToken cancellationToken)
    {
        return Task.CompletedTask;
    }

    public Task<Uri> GetOAuthUriAsync(IAuthSession authSession, AuthOption option, WebhookEndpoint callback, CancellationToken cancellationToken)
    {
        throw new NotImplementedException();
    }

    public Task<AuthToken?> HandleOAuthCallbackAsync(IAuthSession authSession, HttpRequest request, CancellationToken cancellationToken)
    {
        throw new NotImplementedException();
    }

    public AuthOption[] GetAuthOptions() => [new AuthOption(AuthFlow.EmailPassword)];
}
