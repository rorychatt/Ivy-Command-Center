using System.ComponentModel.DataAnnotations;
using Ivy;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;

namespace IvyCommandCenter.Apps;

public class ResourceForm
{
    [Required]
    public string MasterKeyId { get; set; } = "";

    [Required]
    public string Name { get; set; } = "";

    public ResourceKind Kind { get; set; } = ResourceKind.Table;

    public string Path { get; set; } = "";

    public AllowedActions AllowedActions { get; set; } = AllowedActions.All;
}

[App(icon: Icons.Database, description: "Define resources covered by each key", order: 2)]
public class ResourceCatalogApp : ViewBase
{
    public override object? Build()
    {
        var vault = UseService<IKeyVaultService>();
        var client = UseService<IClientProvider>();
        var refreshToken = UseRefreshToken();

        var showCreate = UseState(false);
        var createForm = UseState(() => new ResourceForm());
        var selectedKeyId = UseState<string?>(null);

        var masterKeys = vault.GetMasterKeys();
        var resources = selectedKeyId.Value is not null
            ? vault.GetResources(selectedKeyId.Value)
            : vault.GetResources();

        return Layout.Vertical(
            Layout.Horizontal(
                Text.H2("Resource Catalog"),
                new Button("Add Resource", onClick: _ => showCreate.Set(true))
                    .Icon(Icons.Plus).Variant(ButtonVariant.Primary)
            ).AlignContent(Align.SpaceBetween).Width(Size.Full()),

            masterKeys.Count > 0
                ? Layout.Horizontal(
                    Text.Muted("Filter by key:"),
                    new Button("All", onClick: _ => selectedKeyId.Set(null))
                        .Variant(selectedKeyId.Value is null ? ButtonVariant.Secondary : ButtonVariant.Outline),
                    new Fragment(masterKeys.Select(k =>
                        (object)new Button(k.Name, onClick: _ => selectedKeyId.Set(k.Id))
                            .Variant(selectedKeyId.Value == k.Id ? ButtonVariant.Secondary : ButtonVariant.Outline)
                    ).ToArray())
                ).Gap(2).AlignContent(Align.Center)
                : null,

            resources.Count == 0
                ? (object)new Card(
                    new Callout("No resources defined yet. Add resources to define what each key grants access to.")
                        .Variant(CalloutVariant.Info)
                )
                : Layout.Vertical(
                    resources.Select(resource =>
                    {
                        var masterKey = vault.GetMasterKey(resource.MasterKeyId);
                        return (object)new Card(
                            Layout.Horizontal(
                                Layout.Vertical(
                                    Text.H3(resource.Name),
                                    Text.Muted($"{masterKey?.Name ?? "Unknown Key"} | {resource.Kind} | {resource.Path}"),
                                    Text.Muted($"Actions: {resource.AllowedActions}")
                                ).Width(Size.Grow()),
                                new Button("Delete", onClick: _ =>
                                {
                                    vault.DeleteResource(resource.Id);
                                    client.Toast($"Resource '{resource.Name}' deleted.", "Resources");
                                    refreshToken.Refresh();
                                }).Icon(Icons.Trash).Variant(ButtonVariant.Destructive)
                                    .WithConfirm($"Delete resource '{resource.Name}'?",
                                        "Confirm Delete", confirmLabel: "Delete", destructive: true)
                            ).AlignContent(Align.Center).Width(Size.Full())
                        );
                    })
                ).Gap(3),

            showCreate.Value
                ? createForm.Value.ToForm("Create Resource")
                    .OnSubmit(async model =>
                    {
                        if (vault.GetMasterKey(model.MasterKeyId) is null)
                        {
                            client.Toast("Invalid master key selected.", "Error");
                            return;
                        }
                        vault.AddResource(new Resource
                        {
                            MasterKeyId = model.MasterKeyId,
                            Name = model.Name,
                            Kind = model.Kind,
                            Path = model.Path,
                            AllowedActions = model.AllowedActions
                        });
                        client.Toast($"Resource '{model.Name}' created.", "Resources");
                        showCreate.Set(false);
                        createForm.Set(new ResourceForm());
                        refreshToken.Refresh();
                        await Task.CompletedTask;
                    })
                    .ToDialog(showCreate, "Add Resource")
                : null
        ).Gap(4).Padding(6);
    }
}
