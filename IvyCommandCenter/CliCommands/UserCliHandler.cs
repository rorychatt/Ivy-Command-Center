using Ivy.CommandCenter.Services;
using Microsoft.Extensions.DependencyInjection;

namespace IvyCommandCenter.CliCommands;

public static class UserCliHandler
{
    public static bool TryHandle(string[] args, IServiceProvider services)
    {
        if (args.Length == 0)
            return false;

        var command = args[0].ToLowerInvariant();

        return command switch
        {
            "--help" => HandleHelp(),
            "--add-user" => HandleAddUser(args, services),
            "--set-password" => HandleSetPassword(args, services),
            "--list-users" => HandleListUsers(services),
            "--delete-user" => HandleDeleteUser(args, services),
            _ => false,
        };
    }

    private static bool HandleHelp()
    {
        Console.WriteLine("Usage: IvyCommandCenter [command] [options]");
        Console.WriteLine();
        Console.WriteLine("Commands:");
        Console.WriteLine("  --add-user <username> [--password <password>] [--role <role>]");
        Console.WriteLine("      Create a new user (default role: Admin)");
        Console.WriteLine("  --set-password <username> <password>");
        Console.WriteLine("      Update a user's password");
        Console.WriteLine("  --list-users");
        Console.WriteLine("      Display all users with their roles and status");
        Console.WriteLine("  --delete-user <username>");
        Console.WriteLine("      Delete a user (cannot delete the last admin)");
        Console.WriteLine("  --help");
        Console.WriteLine("      Show this help message");
        Console.WriteLine();
        Console.WriteLine("If no command is given, the server starts normally.");
        Environment.ExitCode = 0;
        return true;
    }

    private static bool HandleAddUser(string[] args, IServiceProvider services)
    {
        if (args.Length < 2)
        {
            Console.Error.WriteLine("Usage: --add-user <username> [--password <password>] [--role <role>]");
            Environment.ExitCode = 1;
            return true;
        }

        var username = args[1];
        string? password = null;
        var roles = new List<string>();

        for (var i = 2; i < args.Length; i++)
        {
            switch (args[i].ToLowerInvariant())
            {
                case "--password" when i + 1 < args.Length:
                    password = args[++i];
                    break;
                case "--role" when i + 1 < args.Length:
                    roles.Add(args[++i]);
                    break;
                default:
                    Console.Error.WriteLine($"Unknown option: {args[i]}");
                    Environment.ExitCode = 1;
                    return true;
            }
        }

        if (roles.Count == 0)
            roles.Add("Admin");

        var userService = services.GetRequiredService<IUserService>();

        try
        {
            var user = userService.CreateUser(username, displayName: null, email: null, roles, password);
            Console.WriteLine($"User '{username}' created with ID {user.Id}");
            Environment.ExitCode = 0;
        }
        catch (ArgumentException ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            Environment.ExitCode = 1;
        }

        return true;
    }

    private static bool HandleSetPassword(string[] args, IServiceProvider services)
    {
        if (args.Length < 3)
        {
            Console.Error.WriteLine("Usage: --set-password <username> <password>");
            Environment.ExitCode = 1;
            return true;
        }

        var username = args[1];
        var password = args[2];

        var vault = services.GetRequiredService<IKeyVaultService>();
        var userService = services.GetRequiredService<IUserService>();

        var user = vault.GetUsers().FirstOrDefault(u =>
            u.Username.Equals(username, StringComparison.OrdinalIgnoreCase));

        if (user is null)
        {
            Console.Error.WriteLine($"Error: User '{username}' not found.");
            Environment.ExitCode = 1;
            return true;
        }

        try
        {
            userService.SetPassword(user.Id, password, user);
            Console.WriteLine($"Password updated for user '{username}'");
            Environment.ExitCode = 0;
        }
        catch (ArgumentException ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            Environment.ExitCode = 1;
        }

        return true;
    }

    private static bool HandleListUsers(IServiceProvider services)
    {
        var vault = services.GetRequiredService<IKeyVaultService>();
        var users = vault.GetUsers();

        Console.WriteLine($"{"Username",-20} {"Roles",-30} {"Active",-6}");
        Console.WriteLine(new string('-', 56));

        foreach (var user in users)
        {
            var roles = string.Join(", ", user.RoleNames);
            Console.WriteLine($"{user.Username,-20} {roles,-30} {user.IsActive,-6}");
        }

        Environment.ExitCode = 0;
        return true;
    }

    private static bool HandleDeleteUser(string[] args, IServiceProvider services)
    {
        if (args.Length < 2)
        {
            Console.Error.WriteLine("Usage: --delete-user <username>");
            Environment.ExitCode = 1;
            return true;
        }

        var username = args[1];

        var vault = services.GetRequiredService<IKeyVaultService>();
        var userService = services.GetRequiredService<IUserService>();

        var user = vault.GetUsers().FirstOrDefault(u =>
            u.Username.Equals(username, StringComparison.OrdinalIgnoreCase));

        if (user is null)
        {
            Console.Error.WriteLine($"Error: User '{username}' not found.");
            Environment.ExitCode = 1;
            return true;
        }

        try
        {
            userService.DeleteUser(user.Id);
            Console.WriteLine($"User '{username}' deleted.");
            Environment.ExitCode = 0;
        }
        catch (InvalidOperationException ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            Environment.ExitCode = 1;
        }

        return true;
    }
}
