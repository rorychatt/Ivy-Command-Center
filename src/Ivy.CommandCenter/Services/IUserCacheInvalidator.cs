namespace Ivy.CommandCenter.Services;

public interface IUserCacheInvalidator
{
    void InvalidateUserCache(string? userId = null);
}
