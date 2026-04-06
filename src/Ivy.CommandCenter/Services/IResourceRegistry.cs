using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Services;

public interface IResourceRegistry
{
    Task Register(Resource resource);
    Task<Resource?> Get(string type, string name);
    Task<IReadOnlyList<Resource>> GetAll();
}
