using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Recovery;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// Whether the policy requires an account to use an authenticator at sign-in. "Admins" are members of the SHIP admin group
/// and protected accounts (adminCount=1, or a member of a protected group such as Domain Admins). When that can't be
/// worked out, the account counts as an admin: asking for a code someone doesn't need beats skipping one they do.
/// </summary>
public sealed partial class AuthenticatorRequirement(
    IOptionsMonitor<AuthenticatorPolicy> policy,
    IOptionsMonitor<AdminPolicy> adminPolicy,
    IRecoveryDirectory recoveryDirectory,
    IAdminDirectory adminDirectory,
    ILogger<AuthenticatorRequirement> logger)
{
    public async Task<bool> IsRequiredAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        var current = policy.CurrentValue;
        return current.Enabled && current.SignIn switch
        {
            AuthenticatorSignIn.RequiredForEveryone => true,
            AuthenticatorSignIn.RequiredForAdmins => await IsAdminAsync(account, cancellationToken),
            _ => false,
        };
    }

    private async Task<bool> IsAdminAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        try
        {
            var details = await recoveryDirectory.FindRecoveryAccountBySidAsync(account.Sid, cancellationToken);
            if (details is null || details.AdminCount != 0 || details.GroupSids is null || details.GroupSids.Any(RecoveryEligibility.IsProtectedGroup))
            {
                return true;
            }

            var admins = adminPolicy.CurrentValue;
            return admins.ConsoleEnabled && await adminDirectory.IsMemberOfGroupAsync(account, admins.Group!.Trim(), cancellationToken);
        }
#pragma warning disable CA1031 // Any failure means "treat as an admin", never "no code needed".
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogAdminCheckFailed(logger, ex, account.SamAccountName);
            return true;
        }
    }

    [LoggerMessage(EventId = 1217, Level = LogLevel.Error, Message = "Couldn't work out whether {Account} is an admin who must use an authenticator app, so they're treated as one.")]
    private static partial void LogAdminCheckFailed(ILogger logger, Exception exception, string account);
}
