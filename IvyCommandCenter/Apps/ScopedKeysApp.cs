using System.ComponentModel.DataAnnotations;
using Ivy;
using IvyCommandCenter.Models;
using IvyCommandCenter.Services;

namespace IvyCommandCenter.Apps;

public class ScopedKeyForm
{
    [Required]
    public string Label { get; set; } = "";

    public DateTime? ExpiresAt { get; set; }
}

[App(icon: Icons.Shield, description: "Create and manage fine-grained scoped keys", order: 3)]
public class ScopedKeysApp : ViewBase
{
    public override object? Build()
    {
        var vault = UseService<KeyVaultService>();
        var scopedKeyService = UseService<ScopedKeyService>();
        var client = UseService<IClientProvider>();
        var refreshToken = UseRefreshToken();

        var showCreate = UseState(false);
        var copiedTokenId = UseState<string?>(null);

        var scopedKeys = vault.GetScopedKeys();

        return Layout.Vertical(
            Layout.Horizontal(
                Text.H2("Scoped Keys"),
                new Button("Create Scoped Key", onClick: _ => showCreate.Set(true))
                    .Icon(Icons.Plus).Variant(ButtonVariant.Primary)
            ).AlignContent(Align.SpaceBetween).Width(Size.Full()),

            scopedKeys.Count == 0
                ? (object)new Card(
                    new Callout("No scoped keys created yet. Create a scoped key to share limited access.")
                        .Variant(CalloutVariant.Info)
                )
                : Layout.Vertical(
                    scopedKeys.OrderByDescending(k => k.CreatedAt).Select(scopedKey =>
                    {
                        var masterKey = vault.GetMasterKey(scopedKey.MasterKeyId);
                        var status = scopedKey.IsRevoked ? "Revoked"
                            : scopedKey.IsExpired ? "Expired"
                            : "Active";
                        var statusVariant = scopedKey.IsActive ? CalloutVariant.Success
                            : CalloutVariant.Warning;
                        var permissionCount = scopedKey.Permissions.Count;

                        return (object)new Card(
                            Layout.Vertical(
                                Layout.Horizontal(
                                    Layout.Vertical(
                                        Text.H3(scopedKey.Label),
                                        Text.Muted($"{masterKey?.Provider ?? "Unknown"} ({masterKey?.Name ?? "?"}) | {permissionCount} permission(s)"),
                                        Text.Muted($"Created {scopedKey.CreatedAt:yyyy-MM-dd HH:mm} | Expires: {(scopedKey.ExpiresAt?.ToString("yyyy-MM-dd") ?? "Never")}")
                                    ).Width(Size.Grow()),
                                    new Callout(status).Variant(statusVariant)
                                ).AlignContent(Align.Center).Width(Size.Full()),
                                Layout.Horizontal(
                                    Text.Monospaced(copiedTokenId.Value == scopedKey.Id ? "Copied!" : scopedKey.Token),
                                    new Button("Copy", onClick: _ =>
                                    {
                                        client.CopyToClipboard(scopedKey.Token);
                                        copiedTokenId.Set(scopedKey.Id);
                                        client.Toast("Token copied to clipboard.", "Scoped Keys");
                                    }).Icon(Icons.Copy).Variant(ButtonVariant.Outline),
                                    scopedKey.IsActive
                                        ? new Button("Revoke", onClick: _ =>
                                        {
                                            scopedKeyService.RevokeKey(scopedKey.Id);
                                            client.Toast($"Key '{scopedKey.Label}' revoked.", "Scoped Keys");
                                            refreshToken.Refresh();
                                        }).Icon(Icons.Ban).Variant(ButtonVariant.Destructive)
                                            .WithConfirm($"Revoke scoped key '{scopedKey.Label}'? This action cannot be undone.",
                                                "Confirm Revoke", confirmLabel: "Revoke", destructive: true)
                                        : null,
                                    new Button("Delete", onClick: _ =>
                                    {
                                        vault.DeleteScopedKey(scopedKey.Id);
                                        client.Toast($"Key '{scopedKey.Label}' deleted.", "Scoped Keys");
                                        refreshToken.Refresh();
                                    }).Icon(Icons.Trash).Variant(ButtonVariant.Ghost)
                                        .WithConfirm($"Delete scoped key '{scopedKey.Label}'?",
                                            "Confirm Delete", confirmLabel: "Delete", destructive: true)
                                ).Gap(2).AlignContent(Align.Center)
                            )
                        );
                    })
                ).Gap(3),

            showCreate.Value
                ? new CreateScopedKeyDialog(showCreate, vault, scopedKeyService, client, refreshToken)
                : null
        ).Gap(4).Padding(6);
    }
}

public class CreateScopedKeyDialog(
    IState<bool> isOpen,
    KeyVaultService vault,
    ScopedKeyService scopedKeyService,
    IClientProvider client,
    RefreshToken refreshToken) : ViewBase
{
    public override object? Build()
    {
        var form = UseState(() => new ScopedKeyForm());
        var selectedMasterKeyId = UseState("");
        var selectedResources = UseState<string[]>([]);
        var selectedActions = UseState(AllowedActions.Read);

        var masterKeys = vault.GetMasterKeys();
        var masterKeyOptions = masterKeys
            .Select(k => new Option<string>($"{k.Name} ({k.Provider})", k.Id))
            .ToArray();

        var availableResources = selectedMasterKeyId.Value is { Length: > 0 }
            ? vault.GetResources(selectedMasterKeyId.Value)
            : [];

        var resourceOptions = availableResources
            .Select(r => new Option<string>($"{r.Name} ({r.Kind} - {r.Path})", r.Id))
            .ToArray();

        return Layout.Vertical(
            form.Value.ToForm(),

            selectedMasterKeyId.ToSelectInput(masterKeyOptions)
                .Placeholder("Select a master key...")
                .WithField().Label("Master Key"),

            availableResources.Count > 0
                ? Layout.Vertical(
                    selectedResources.ToSelectInput(resourceOptions)
                        .Variant(SelectInputVariant.List)
                        .WithField().Label("Resources"),
                    Text.H3("Allowed Actions"),
                    Layout.Horizontal(
                        Enum.GetValues<AllowedActions>()
                            .Where(a => a != AllowedActions.None && a != AllowedActions.All)
                            .Select(action =>
                            {
                                var isSelected = (selectedActions.Value & action) == action;
                                return (object)new Button(action.ToString(), onClick: _ =>
                                {
                                    selectedActions.Set(isSelected
                                        ? selectedActions.Value & ~action
                                        : selectedActions.Value | action);
                                }).Variant(isSelected ? ButtonVariant.Secondary : ButtonVariant.Outline);
                            })
                    ).Gap(1)
                )
                : null,

            new Button("Create Scoped Key", onClick: _ =>
            {
                if (string.IsNullOrWhiteSpace(selectedMasterKeyId.Value) || string.IsNullOrWhiteSpace(form.Value.Label))
                {
                    client.Toast("Please fill in all required fields.", "Error");
                    return;
                }
                if (selectedResources.Value.Length == 0)
                {
                    client.Toast("Please select at least one resource.", "Error");
                    return;
                }

                var permissions = selectedResources.Value
                    .Select(rid => new Permission { ResourceId = rid, AllowedActions = selectedActions.Value })
                    .ToList();

                scopedKeyService.CreateScopedKey(
                    selectedMasterKeyId.Value,
                    form.Value.Label,
                    permissions,
                    form.Value.ExpiresAt);

                client.Toast($"Scoped key '{form.Value.Label}' created.", "Scoped Keys");
                isOpen.Set(false);
                refreshToken.Refresh();
            }).Variant(ButtonVariant.Primary).Icon(Icons.Plus)
        ).Gap(4).ToDialog(isOpen, "Create Scoped Key");
    }
}
