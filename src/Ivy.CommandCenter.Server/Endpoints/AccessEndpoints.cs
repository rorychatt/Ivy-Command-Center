using Ivy.CommandCenter.Authorization;
using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Server.Endpoints;

public static class AccessEndpoints
{
    public static RouteGroupBuilder MapAccessEndpoints(this RouteGroupBuilder group)
    {
        group.MapPost("/check", async (AccessRequest request, AccessGate gate) =>
        {
            var result = await gate.Evaluate(request);
            return Results.Ok(result);
        });

        return group;
    }
}
