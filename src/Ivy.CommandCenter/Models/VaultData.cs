namespace Ivy.CommandCenter.Models;

public class VaultData
{
    public List<MasterKey> MasterKeys { get; set; } = [];
    public List<Resource> Resources { get; set; } = [];
    public List<ScopedKey> ScopedKeys { get; set; } = [];
    public List<User> Users { get; set; } = [];
    public List<Role> Roles { get; set; } = [];
    public bool SetupCompleted { get; set; }
}
