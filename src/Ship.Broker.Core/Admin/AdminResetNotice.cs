using Microsoft.Extensions.Logging;
using Ship.Broker.Core.ContactVerification;
using Ship.Broker.Core.Recovery;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// Tells a user at their recovery email that an admin reset their password (the "Notify the user" option of the reset
/// dialog). The address is the one password recovery uses, looked up with the broker's rights by the user's SID; the admin
/// only ever sees it partly hidden. Notices share the hourly notice limits of recovery email changes, mail goes out in the
/// background, and nothing about the notice can make the reset itself fail.
/// </summary>
public sealed partial class AdminResetNotice(
    IRecoveryDirectory directory, IBrokerMailer mailer, ContactCodeThrottle throttle, SecureAccount.SecureAccountLinks links, TimeProvider timeProvider,
    ILogger<AdminResetNotice> logger)
{
    /// <summary>Where a notice would go, partly hidden; null when none can be sent (no address, or mail isn't set up).</summary>
    public async Task<string?> AddressAsync(AdminUserDetails user, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);
        return mailer.IsConfigured && await ReadAddressAsync(user, cancellationToken) is { } address ? ContactMail.Mask(address) : null;
    }

    /// <summary>Sends the notice after a reset, in the background. Reasons it can't go out are logged.</summary>
    public async Task SendAsync(AdminSession admin, AdminUserDetails user, bool mustChange)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(user);
        var name = user.Summary.SamAccountName;
        if (!mailer.IsConfigured)
        {
            LogNotSent(logger, admin.Account.SamAccountName, name, "mail isn't set up");
            return;
        }

        if (await ReadAddressAsync(user, CancellationToken.None) is not { } address)
        {
            LogNotSent(logger, admin.Account.SamAccountName, name, "the account has no recovery email, or it couldn't be read");
            return;
        }

        if (!throttle.TryReserve(
                (ContactCodeThrottle.NoticeKey(ContactCodeThrottle.AccountKey(user.Summary.Sid)), ContactCodeThrottle.PerAccount),
                (ContactCodeThrottle.NoticeKey(ContactCodeThrottle.AddressKey(address)), ContactCodeThrottle.PerAddress)))
        {
            LogNotSent(logger, admin.Account.SamAccountName, name, "too many notices for this account or address in the last hour");
            return;
        }

        var account = AdminActions.ToAccount(user);
        var mail = SecureAccount.SecureAccountMail.WithLink(
            AdminMail.PasswordReset(account, address, admin.Account.DisplayName, timeProvider.GetUtcNow(), mustChange), links.LinkFor(account));
        _ = Task.Run(async () =>
        {
            try
            {
                await mailer.SendAsync(mail, CancellationToken.None);
                LogSent(logger, admin.Account.SamAccountName, name);
            }
#pragma warning disable CA1031 // A background send has nobody to report to but the event log.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                LogSendFailed(logger, ex, admin.Account.SamAccountName, name);
            }
        });
    }

    private async Task<string?> ReadAddressAsync(AdminUserDetails user, CancellationToken cancellationToken)
    {
        try
        {
            var account = await directory.FindRecoveryAccountBySidAsync(user.Summary.Sid, cancellationToken);
            // The SID must still name the same account the admin opened.
            return account is not null && string.Equals(account.Account.Sid, user.Summary.Sid, StringComparison.OrdinalIgnoreCase) &&
                   account.RecoveryEmail?.Trim() is { Length: > 0 } address
                ? address
                : null;
        }
#pragma warning disable CA1031 // The notice is optional; a failed lookup only means no notice.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogLookupFailed(logger, ex, user.Summary.SamAccountName);
            return null;
        }
    }

    [LoggerMessage(EventId = 7403, Level = LogLevel.Information, Message = "Admin {Admin}: {Account} was told at their recovery email that their password was reset.")]
    private static partial void LogSent(ILogger logger, string admin, string account);

    [LoggerMessage(EventId = 7404, Level = LogLevel.Error, Message = "Admin {Admin}: telling {Account} about their password reset failed.")]
    private static partial void LogSendFailed(ILogger logger, Exception exception, string admin, string account);

    [LoggerMessage(EventId = 7405, Level = LogLevel.Warning, Message = "Admin {Admin}: {Account} wasn't told about their password reset: {Reason}.")]
    private static partial void LogNotSent(ILogger logger, string admin, string account, string reason);

    [LoggerMessage(EventId = 7406, Level = LogLevel.Warning, Message = "The recovery email of {Account} couldn't be looked up for a password reset notice.")]
    private static partial void LogLookupFailed(ILogger logger, Exception exception, string account);
}
