using Microsoft.Extensions.Logging;
using Ship.Broker.Core.AppTiles;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;

namespace Ship.Broker.Core.Passwords;

/// <summary>
/// <see cref="BrokerOperations.ChangePassword"/>. Needs the current password, so it goes through the same
/// <see cref="CredentialGate"/> as sign-in: same throttle, generic answer and timing floor. When SHIP has password rules of
/// its own, they're checked once the directory has proven the current password and before it changes anything, in the same
/// bind, so only someone who knows it learns what the rules say about the new one, and no extra bind is spent.
/// </summary>
public sealed partial class ChangePasswordOperation(
    CredentialGate gate,
    IAccountDirectory directory,
    PasswordQualityChecker quality,
    SecurityNotices notices,
    PasswordApps passwordApps,
    ILogger<ChangePasswordOperation> logger) : IDirectoryChangeOperation
{
    public string Name => BrokerOperations.ChangePassword;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<PasswordChangeRequest>(request, out var input) ||
            LoginName.Normalize(input.Username) is not { } login ||
            !BrokerRequests.IsValidPassword(input.CurrentPassword) ||
            !BrokerRequests.IsValidPassword(input.NewPassword))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        // Refused for everyone alike, before any account is looked up, so it says nothing about the username.
        if (quality.RulesFor(login, "password change") is not { } rules)
        {
            return PasswordQualityVerdict.Unavailable.ToResponse(request);
        }

        var entry = await gate.EnterAsync(login, cancellationToken);
        if (entry.Account is not { } account)
        {
            LogPasswordChangeRefused(logger, login, entry.RefusalReason!);
            return await gate.FailAsync(request, entry, cancellationToken);
        }

        // SHIP's rules are checked once the current password is proven, inside the directory's change: on OpenLDAP every
        // bind with an expired password uses up a grace login, so the check mustn't cost a bind of its own.
        PasswordQualityVerdict? refused = null;
        Func<CancellationToken, Task<bool>>? beforeChange = rules.HasRules
            ? async ct =>
            {
                var owner = await PasswordOwner.ReadAsync(directory, account, rules, ct);
                var verdict = await quality.CheckAsync(rules, input.NewPassword, owner, "password change", ct);
                refused = verdict.IsAllowed ? null : verdict;
                return verdict.IsAllowed;
            }
            : null;

        switch (await directory.ChangePasswordAsync(account, input.CurrentPassword, input.NewPassword, beforeChange, cancellationToken))
        {
            case PasswordChangeOutcome.Stopped when refused is { } verdict:
                gate.Succeeded(account);
                LogPasswordChangeRefused(logger, account.SamAccountName, "the new password breaks the password rules: " + verdict.Codes);
                return verdict.ToResponse(request);

            case PasswordChangeOutcome.Changed:
                gate.Succeeded(account);
                LogPasswordChanged(logger, account.SamAccountName);
                notices.ByOwner(SecurityEvent.PasswordChanged, account, request);
                // The apps to sign in to again (app tiles marked so): never fails the change, at most a short wait.
                return BrokerResponse.Ok(request.Id, new PasswordChangeResult(account.ToSummary(), await passwordApps.ForAsync(account, cancellationToken)));

            case PasswordChangeOutcome.Rejected:
                gate.Succeeded(account);
                LogPasswordChangeRefused(logger, account.SamAccountName, "new password breaks a domain rule");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.PasswordRejected,
                    "The new password wasn't accepted. It may be too short or too simple, match one of your recent passwords, or your password may have been changed too recently.");

            case PasswordChangeOutcome.ExpiredNoChange:
                gate.Succeeded(account);
                LogPasswordChangeRefused(logger, account.SamAccountName, "password expired with no grace logins left, so it can't be used to change it");
                return PasswordSignInOperation.PasswordExpiredNoChange(request);

            case PasswordChangeOutcome.Denied:
                LogPasswordChangeRefused(logger, account.SamAccountName, "the directory doesn't allow this account to change its password");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Denied, "This account isn't allowed to change its own password. Ask an administrator.");

            default:
                LogPasswordChangeRefused(logger, account.SamAccountName, "wrong current password or account unavailable");
                return await gate.FailAsync(request, entry, cancellationToken);
        }
    }

    [LoggerMessage(EventId = 1005, Level = LogLevel.Information, Message = "Password changed by {Account}.")]
    private static partial void LogPasswordChanged(ILogger logger, string account);

    [LoggerMessage(EventId = 1006, Level = LogLevel.Warning, Message = "Password change refused for '{Login}': {Reason}.")]
    private static partial void LogPasswordChangeRefused(ILogger logger, string login, string reason);
}
