using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;

namespace Ivy.CommandCenter.Server.Endpoints;

public static class RoleEndpoints
{
    public static RouteGroupBuilder MapRoleEndpoints(this RouteGroupBuilder group)
    {
        group.MapGet("/", async (IRoleService roleService) =>
        {
            var roles = await roleService.GetAllRoles();
            return Results.Ok(roles);
        });

        group.MapGet("/{name}", async (string name, IRoleService roleService) =>
        {
            var role = await roleService.GetRole(name);
            return role is not null ? Results.Ok(role) : Results.NotFound();
        });

        group.MapPost("/", async (Role role, IRoleService roleService) =>
        {
            await roleService.CreateRole(role);
            return Results.Created($"/api/roles/{role.Name}", role);
        });

        group.MapDelete("/{name}", async (string name, IRoleService roleService) =>
        {
            await roleService.DeleteRole(name);
            return Results.NoContent();
        });

        return group;
    }
}
