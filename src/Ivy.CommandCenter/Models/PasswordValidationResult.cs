namespace Ivy.CommandCenter.Models;

public record PasswordValidationResult(bool IsValid, IReadOnlyList<string> Errors);
