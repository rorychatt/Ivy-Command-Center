using Ivy.CommandCenter.Services;

namespace Ivy.CommandCenter.Server.Endpoints;

public static class PermissionEndpoints
{
    public static RouteGroupBuilder MapPermissionEndpoints(this RouteGroupBuilder group)
    {
        group.MapGet("/{userId}", async (string userId, IPermissionService permissionService) =>
        {
            var permissions = await permissionService.GetPermissionsForUser(userId);
            return Results.Ok(permissions);
        });

        return group;
    }
}
