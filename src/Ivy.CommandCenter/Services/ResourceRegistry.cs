using System.Collections.Concurrent;
using Ivy.CommandCenter.Models;

namespace Ivy.CommandCenter.Services;

public class ResourceRegistry : IResourceRegistry
{
    private readonly ConcurrentDictionary<string, Resource> _resources = new(StringComparer.OrdinalIgnoreCase);

    private static string Key(string type, string name) => $"{type}:{name}";

    public Task Register(Resource resource)
    {
        _resources[Key(resource.Type, resource.Name)] = resource;
        return Task.CompletedTask;
    }

    public Task<Resource?> Get(string type, string name)
    {
        _resources.TryGetValue(Key(type, name), out var resource);
        return Task.FromResult(resource);
    }

    public Task<IReadOnlyList<Resource>> GetAll()
    {
        IReadOnlyList<Resource> resources = _resources.Values.ToList();
        return Task.FromResult(resources);
    }
}
