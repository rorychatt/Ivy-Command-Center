using System.ComponentModel.DataAnnotations;
using Ivy;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;

namespace IvyCommandCenter.Apps;

public class ScopedKeyForm
{
    [Required]
    public string MasterKeyId { get; set; } = "";

    [Required]
    public string Label { get; set; } = "";

    public DateTime? ExpiresAt { get; set; }
}

[App(icon: Icons.Shield, description: "Create and manage fine-grained scoped keys", order: 3)]
public class ScopedKeysApp : ViewBase
{
    public override object? Build()
    {
        var vault = UseService<IKeyVaultService>();
        var scopedKeyService = UseService<ScopedKeyService>();
        var client = UseService<IClientProvider>();
        var refreshToken = UseRefreshToken();

        var showCreate = UseState(false);
        var copiedTokenId = UseState<string?>(null);
        var showTokenFor = UseState<string?>(null);
        var showReEncrypt = UseState(false);
        var reEncryptKeyId = UseState<string?>(null);
        var reEncryptValue = UseState("");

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
                        var createdByDisplay = scopedKey.CreatedByUserId is not null
                            ? vault.GetUser(scopedKey.CreatedByUserId)?.Username ?? scopedKey.CreatedByUserId
                            : null;

                        return (object)new Card(
                            Layout.Vertical(
                                Layout.Horizontal(
                                    Layout.Vertical(
                                        Text.H3(scopedKey.Label),
                                        Text.Muted($"{masterKey?.Provider ?? "Unknown"} ({masterKey?.Name ?? "?"}) | {permissionCount} permission(s)"),
                                        Text.Muted($"Created {scopedKey.CreatedAt:yyyy-MM-dd HH:mm} | Expires: {(scopedKey.ExpiresAt?.ToString("yyyy-MM-dd") ?? "Never")}"),
                                        createdByDisplay is not null ? Text.Muted($"Created by: {createdByDisplay}") : null
                                    ).Width(Size.Grow()),
                                    new Callout(status).Variant(statusVariant)
                                ).AlignContent(Align.Center).Width(Size.Full()),
                                Layout.Horizontal(
                                    Text.Monospaced(copiedTokenId.Value == scopedKey.Id
                                        ? "Copied!"
                                        : showTokenFor.Value == scopedKey.Id
                                            ? scopedKey.Token
                                            : scopedKey.MaskedToken),
                                    new Button(showTokenFor.Value == scopedKey.Id ? "Hide" : "Reveal", onClick: _ =>
                                        showTokenFor.Set(showTokenFor.Value == scopedKey.Id ? null : scopedKey.Id))
                                        .Icon(showTokenFor.Value == scopedKey.Id ? Icons.EyeOff : Icons.Eye)
                                        .Variant(ButtonVariant.Outline)
                                        .Disabled(scopedKey.DecryptionFailed),
                                    new Button("Copy", onClick: _ =>
                                    {
                                        client.CopyToClipboard(scopedKey.Token);
                                        copiedTokenId.Set(scopedKey.Id);
                                        client.Toast("Token copied to clipboard.", "Scoped Keys");
                                    }).Icon(Icons.Copy).Variant(ButtonVariant.Outline)
                                        .Disabled(scopedKey.DecryptionFailed),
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
                                ).Gap(2).AlignContent(Align.Center),
                                scopedKey.DecryptionFailed
                                    ? Layout.Horizontal(
                                        new Callout("Decryption failed — this token could not be read.")
                                            .Variant(CalloutVariant.Warning),
                                        new Button("Re-encrypt", onClick: _ =>
                                        {
                                            reEncryptKeyId.Set(scopedKey.Id);
                                            reEncryptValue.Set("");
                                            showReEncrypt.Set(true);
                                        }).Icon(Icons.RefreshCw).Variant(ButtonVariant.Warning)
                                    ).Gap(2).AlignContent(Align.Center)
                                    : null
                            )
                        );
                    })
                ).Gap(3),

            showCreate.Value
                ? new CreateScopedKeyDialog(showCreate, vault, scopedKeyService, client, refreshToken)
                : null,

            showReEncrypt.Value
                ? Layout.Vertical(
                    Text.Muted($"Enter the original plaintext token for '{vault.GetScopedKey(reEncryptKeyId.Value!)?.Label ?? "Unknown"}'. It will be re-encrypted with the current encryption key."),
                    reEncryptValue.ToTextInput().WithField().Label("Token")
                ).ToForm("Re-encrypt")
                    .OnSubmit(async _ =>
                    {
                        var existing = vault.GetScopedKey(reEncryptKeyId.Value!);
                        if (existing is not null)
                        {
                            existing.Token = reEncryptValue.Value;
                            vault.UpdateScopedKey(existing);
                            client.Toast($"Token for '{existing.Label}' re-encrypted successfully.", "Scoped Keys");
                        }
                        else
                        {
                            client.Toast("Scoped key not found — it may have been deleted.", "Scoped Keys");
                        }
                        showReEncrypt.Set(false);
                        reEncryptKeyId.Set(null);
                        reEncryptValue.Set("");
                        refreshToken.Refresh();
                        await Task.CompletedTask;
                    })
                    .ToDialog(showReEncrypt, "Re-encrypt Token")
                : null
        ).Gap(4).Padding(6);
    }
}

public class CreateScopedKeyDialog(
    IState<bool> isOpen,
    IKeyVaultService vault,
    ScopedKeyService scopedKeyService,
    IClientProvider client,
    RefreshToken refreshToken) : ViewBase
{
    public override object? Build()
    {
        var form = UseState(() => new ScopedKeyForm());
        var selectedResources = UseState<HashSet<string>>(() => []);
        var selectedActions = UseState(AllowedActions.Read);

        var masterKeys = vault.GetMasterKeys();
        var availableResources = form.Value.MasterKeyId is { Length: > 0 }
            ? vault.GetResources(form.Value.MasterKeyId)
            : [];

        return Layout.Vertical(
            form.Value.ToForm()
                .Label(f => f.MasterKeyId, "Master Key ID")
                .Description(f => f.MasterKeyId, string.Join(", ", masterKeys.Select(k => $"{k.Id} ({k.Name})"))),

            availableResources.Count > 0
                ? Layout.Vertical(
                    Text.H3("Select Resources"),
                    Layout.Vertical(
                        availableResources.Select(r =>
                        {
                            var isSelected = selectedResources.Value.Contains(r.Id);
                            return (object)new Button(
                                $"{(isSelected ? "[x]" : "[ ]")} {r.Name} ({r.Kind} - {r.Path})",
                                onClick: _ =>
                                {
                                    var newSet = new HashSet<string>(selectedResources.Value);
                                    if (isSelected) newSet.Remove(r.Id);
                                    else newSet.Add(r.Id);
                                    selectedResources.Set(newSet);
                                }
                            ).Variant(isSelected ? ButtonVariant.Secondary : ButtonVariant.Outline)
                                .Width(Size.Full());
                        })
                    ).Gap(1),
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
                if (string.IsNullOrWhiteSpace(form.Value.MasterKeyId) || string.IsNullOrWhiteSpace(form.Value.Label))
                {
                    client.Toast("Please fill in all required fields.", "Error");
                    return;
                }
                if (selectedResources.Value.Count == 0)
                {
                    client.Toast("Please select at least one resource.", "Error");
                    return;
                }

                var permissions = selectedResources.Value
                    .Select(rid => new Permission { ResourceId = rid, AllowedActions = selectedActions.Value })
                    .ToList();

                scopedKeyService.CreateScopedKey(
                    form.Value.MasterKeyId,
                    form.Value.Label,
                    permissions,
                    form.Value.ExpiresAt,
                    createdByUserId: null);

                client.Toast($"Scoped key '{form.Value.Label}' created.", "Scoped Keys");
                isOpen.Set(false);
                refreshToken.Refresh();
            }).Variant(ButtonVariant.Primary).Icon(Icons.Plus)
        ).Gap(4).ToDialog(isOpen, "Create Scoped Key");
    }
}
