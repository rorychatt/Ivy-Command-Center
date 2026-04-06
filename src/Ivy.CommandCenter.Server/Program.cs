using Ivy.CommandCenter.Authorization;
using Ivy.CommandCenter.Services;
using Ivy.CommandCenter.Server.Endpoints;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSingleton<IRoleService, RoleService>();
builder.Services.AddSingleton<IPolicyStore, PolicyStore>();
builder.Services.AddSingleton<IResourceRegistry, ResourceRegistry>();
builder.Services.AddSingleton<IPermissionService, PermissionService>();
builder.Services.AddSingleton<PolicyEvaluator>();
builder.Services.AddSingleton<AccessGate>();

var app = builder.Build();

app.MapGroup("/api/permissions").MapPermissionEndpoints();
app.MapGroup("/api/roles").MapRoleEndpoints();
app.MapGroup("/api/access").MapAccessEndpoints();
app.MapGroup("/api/policies").MapPolicyEndpoints();

app.Run();
