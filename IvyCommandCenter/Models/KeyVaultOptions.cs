namespace IvyCommandCenter.Models;

public class KeyVaultOptions
{
    public string VaultDirectory { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        ".ivy-command-center");
}
