using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;

namespace Ivy.CommandCenter.Server.Endpoints;

public static class PolicyEndpoints
{
    public static RouteGroupBuilder MapPolicyEndpoints(this RouteGroupBuilder group)
    {
        group.MapPut("/", async (AccessPolicy policy, IPolicyStore policyStore) =>
        {
            await policyStore.SetPolicy(policy);
            return Results.Ok(policy);
        });

        group.MapDelete("/{userId}", async (string userId, IPolicyStore policyStore) =>
        {
            await policyStore.RemovePolicy(userId);
            return Results.NoContent();
        });

        return group;
    }
}
