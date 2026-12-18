namespace Ship.Broker.Core.Admin;

/// <summary>
/// Whether a user may change their own password, for the places that would require them to (must change at next sign-in):
/// the answer read as the admin, with anything that keeps SHIP from telling counted as "maybe not" (fail closed).
/// </summary>
public static class PasswordChangeAllowed
{
    /// <summary>
    /// True when the user may change it, false when their permissions deny it, null when SHIP can't tell (including a
    /// directory that doesn't say).
    /// </summary>
    public static async Task<bool?> MayChangeAsync(IAdminAccountDirectory accounts, DirectoryAccount admin, Guid user, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(accounts);
        try
        {
            return await accounts.ReadCannotChangePasswordAsync(admin, user, cancellationToken) is { } denied ? !denied : null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;
        }
    }
}
