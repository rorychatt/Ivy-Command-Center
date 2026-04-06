using System.Net.Http.Json;

namespace Ivy.CommandCenter.Client;

public record ClientAccessRequest(string UserId, string Resource, string Action, string? Scope = null);
public record ClientAccessResult(bool Allowed, string Reason);
public record ClientPermission(string Resource, string Action, string? Scope);

public class CommandCenterClient : IDisposable
{
    private readonly HttpClient _http;

    public CommandCenterClient(string baseUrl)
    {
        _http = new HttpClient { BaseAddress = new Uri(baseUrl) };
    }

    public CommandCenterClient(HttpClient httpClient)
    {
        _http = httpClient;
    }

    public async Task<bool> CanAccess(string userId, string resource, string action, string? scope = null)
    {
        var result = await CheckAccess(new ClientAccessRequest(userId, resource, action, scope));
        return result.Allowed;
    }

    public async Task<ClientAccessResult> CheckAccess(ClientAccessRequest request)
    {
        var response = await _http.PostAsJsonAsync("/api/access/check", request);
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<ClientAccessResult>())!;
    }

    public async Task<IReadOnlyList<ClientPermission>> GetPermissions(string userId)
    {
        var response = await _http.GetAsync($"/api/permissions/{userId}");
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<List<ClientPermission>>())!;
    }

    public void Dispose()
    {
        _http.Dispose();
    }
}
