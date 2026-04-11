using System.ComponentModel.DataAnnotations;
using Ivy;
using Ivy.CommandCenter.Models;
using Ivy.CommandCenter.Services;

namespace IvyCommandCenter.Apps;

public class MasterKeyForm
{
    [Required]
    public string Name { get; set; } = "";

    [Required]
    public string Provider { get; set; } = "";

    public ResourceType ResourceType { get; set; } = ResourceType.Api;

    [Required]
    public string Value { get; set; } = "";
}

[App(icon: Icons.Key, description: "Register and manage wildcard/master keys", order: 1)]
public class KeyVaultApp : ViewBase
{
    public override object? Build()
    {
        var vault = UseService<IKeyVaultService>();
        var client = UseService<IClientProvider>();
        var refreshToken = UseRefreshToken();

        var showCreate = UseState(false);
        var showValueFor = UseState<string?>(null);
        var showEdit = UseState(false);
        var editKeyId = UseState<string?>(null);
        var editForm = UseState(() => new MasterKeyForm());

        var keys = vault.GetMasterKeys();

        var createForm = UseState(() => new MasterKeyForm());

        return Layout.Vertical(
            Layout.Horizontal(
                Text.H2("Key Vault"),
                Layout.Horizontal(
                    new Button("Rotate Encryption Key", onClick: async _ =>
                    {
                        try
                        {
                            var progress = new Progress<string>(msg => client.Toast(msg, "Key Vault"));
                            await vault.RotateEncryptionKeyAsync(progress);
                            refreshToken.Refresh();
                        }
                        catch (Exception ex)
                        {
                            client.Toast($"Key rotation failed: {ex.Message}", "Key Vault");
                        }
                    }).Icon(Icons.RefreshCw).Variant(ButtonVariant.Outline)
                        .WithConfirm(
                            "This will generate a new encryption key and re-encrypt all vault entries. A backup of the old key will be saved to .vault-key.bak. Continue?",
                            "Confirm Key Rotation", confirmLabel: "Rotate", destructive: true),
                    new Button("Add Key", onClick: _ => showCreate.Set(true))
                        .Icon(Icons.Plus).Variant(ButtonVariant.Primary)
                ).Gap(2)
            ).AlignContent(Align.SpaceBetween).Width(Size.Full()),

            keys.Count == 0
                ? (object)new Card(
                    new Callout("No master keys registered yet. Add your first key to get started.")
                        .Variant(CalloutVariant.Info)
                )
                : Layout.Vertical(
                    keys.Select(key => new Card(
                        Layout.Vertical(
                            Layout.Horizontal(
                                Layout.Vertical(
                                    Text.H3(key.Name),
                                    Text.Muted($"{key.Provider} | {key.ResourceType} | Created {key.CreatedAt:yyyy-MM-dd}")
                                ).Width(Size.Grow()),
                                Layout.Horizontal(
                                    new Button(showValueFor.Value == key.Id ? "Hide" : "Reveal", onClick: _ =>
                                        showValueFor.Set(showValueFor.Value == key.Id ? null : key.Id))
                                        .Icon(showValueFor.Value == key.Id ? Icons.EyeOff : Icons.Eye)
                                        .Variant(ButtonVariant.Outline)
                                        .Disabled(key.DecryptionFailed),
                                    new Button("Edit", onClick: _ =>
                                    {
                                        editForm.Set(new MasterKeyForm
                                        {
                                            Name = key.Name,
                                            Provider = key.Provider,
                                            ResourceType = key.ResourceType,
                                            Value = key.Value
                                        });
                                        editKeyId.Set(key.Id);
                                        showEdit.Set(true);
                                    }).Icon(Icons.Pencil).Variant(ButtonVariant.Outline),
                                    new Button("Delete", onClick: _ =>
                                    {
                                        vault.DeleteMasterKey(key.Id);
                                        client.Toast($"Key '{key.Name}' deleted.", "Key Vault");
                                        refreshToken.Refresh();
                                    }).Icon(Icons.Trash).Variant(ButtonVariant.Destructive)
                                        .WithConfirm($"Delete key '{key.Name}'? This will also remove all associated resources and scoped keys.",
                                            "Confirm Delete", confirmLabel: "Delete", destructive: true)
                                ).Gap(2)
                            ).AlignContent(Align.Center).Width(Size.Full()),
                            showValueFor.Value == key.Id
                                ? Text.Monospaced(key.Value)
                                : Text.Monospaced(key.MaskedValue),
                            key.DecryptionFailed
                                ? new Callout("Decryption failed — this key's value could not be read. Try rotating the encryption key or restoring from backup.")
                                    .Variant(CalloutVariant.Warning)
                                : null
                        )
                    ))
                ).Gap(3),

            showCreate.Value
                ? createForm.Value.ToForm("Create Key")
                    .OnSubmit(async model =>
                    {
                        try
                        {
                            vault.AddMasterKey(new MasterKey
                            {
                                Name = model.Name,
                                Provider = model.Provider,
                                ResourceType = model.ResourceType,
                                Value = model.Value
                            });
                            client.Toast($"Key '{model.Name}' created.", "Key Vault");
                        }
                        catch (InvalidOperationException ex)
                        {
                            client.Toast($"Failed to create key: {ex.Message}", "Key Vault");
                        }
                        showCreate.Set(false);
                        createForm.Set(new MasterKeyForm());
                        refreshToken.Refresh();
                        await Task.CompletedTask;
                    })
                    .ToDialog(showCreate, "Add Master Key")
                : null,

            showEdit.Value
                ? editForm.Value.ToForm("Edit Key")
                    .OnSubmit(async model =>
                    {
                        var existing = vault.GetMasterKey(editKeyId.Value!);
                        if (existing is not null)
                        {
                            existing.Name = model.Name;
                            existing.Provider = model.Provider;
                            existing.ResourceType = model.ResourceType;
                            existing.Value = model.Value;
                            try
                            {
                                vault.UpdateMasterKey(existing);
                                client.Toast($"Key '{model.Name}' updated.", "Key Vault");
                            }
                            catch (Exception ex)
                            {
                                client.Toast($"Failed to update key: {ex.Message}", "Key Vault");
                            }
                        }
                        else
                        {
                            client.Toast("Key not found — it may have been deleted.", "Key Vault");
                        }
                        showEdit.Set(false);
                        editKeyId.Set(null);
                        editForm.Set(new MasterKeyForm());
                        refreshToken.Refresh();
                        await Task.CompletedTask;
                    })
                    .ToDialog(showEdit, "Edit Master Key")
                : null
        ).Gap(4).Padding(6);
    }
}
