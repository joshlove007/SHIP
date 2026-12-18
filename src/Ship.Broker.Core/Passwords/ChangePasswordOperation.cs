using Microsoft.Extensions.Logging;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;

namespace Ship.Broker.Core.Passwords;

/// <summary>
/// <see cref="BrokerOperations.ChangePassword"/>. Needs the current password, so it goes through the same
/// <see cref="CredentialGate"/> as sign-in: same throttle, generic answer and timing floor. When SHIP has password rules of
/// its own, the current password is checked first, so only someone who knows it learns what the rules say about the new one.
/// </summary>
public sealed partial class ChangePasswordOperation(
    CredentialGate gate, IAccountDirectory directory, PasswordQualityChecker quality, SecurityNotices notices, ILogger<ChangePasswordOperation> logger) : IBrokerOperation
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

        if (rules.HasRules)
        {
            if (await directory.CheckPasswordAsync(account, input.CurrentPassword, cancellationToken) == PasswordCheckOutcome.Invalid)
            {
                LogPasswordChangeRefused(logger, account.SamAccountName, "wrong current password or account unavailable");
                return await gate.FailAsync(request, entry, cancellationToken);
            }

            gate.Succeeded(account);
            var verdict = await quality.CheckAsync(rules, input.NewPassword, PasswordOwner.From(account), "password change", cancellationToken);
            if (!verdict.IsAllowed)
            {
                LogPasswordChangeRefused(logger, account.SamAccountName, "the new password breaks the password rules: " + verdict.Codes);
                return verdict.ToResponse(request);
            }
        }

        switch (await directory.ChangePasswordAsync(account, input.CurrentPassword, input.NewPassword, cancellationToken))
        {
            case PasswordChangeOutcome.Changed:
                gate.Succeeded(account);
                LogPasswordChanged(logger, account.SamAccountName);
                notices.ByOwner(SecurityEvent.PasswordChanged, account, request);
                return BrokerResponse.Ok(request.Id, new PasswordChangeResult(account.ToSummary()));

            case PasswordChangeOutcome.Rejected:
                gate.Succeeded(account);
                LogPasswordChangeRefused(logger, account.SamAccountName, "new password breaks a domain rule");
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.PasswordRejected,
                    "The new password doesn't meet the domain's rules. It may be too short or too simple, match a recent password, or your password may have been changed too recently.");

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
