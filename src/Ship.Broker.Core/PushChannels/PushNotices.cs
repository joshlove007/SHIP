using Microsoft.Extensions.Logging;
using Ship.Broker.Core.ContactVerification;

namespace Ship.Broker.Core.PushChannels;

/// <summary>
/// Notices to an account's push destination, besides email: security notices and the notice after a password reset. Only
/// while <see cref="PushChannelsPolicy.SecurityNotices"/> is on and the account has a usable destination; hourly limits like
/// mail. Never throws: a notice that doesn't go out is logged and dropped.
/// </summary>
public sealed partial class PushNotices(PushSender sender, PushDestinations destinations, ContactCodeThrottle throttle, ILogger<PushNotices> logger)
{
    /// <summary>Push notices one account may get per hour.</summary>
    public const int PerAccount = 10;

    /// <summary>Whether notices go to push channels at all now (the section is usable, has a channel on, and sends notices).</summary>
    public bool On => sender.Policy is { SecurityNotices: true } current && current.Enabled.Any();

    /// <returns>True when it went out.</returns>
    public async Task<bool> SendAsync(DirectoryAccount account, PushMessage message, string what, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(message);
        if (sender.Policy is not { SecurityNotices: true } current ||
            await destinations.UsableAsync(account, current, cancellationToken) is not { } destination ||
            !sender.CanSend(current, destination.Kind))
        {
            return false;
        }

        if (!throttle.TryReserve(("push-notice:" + ContactCodeThrottle.AccountKey(account.Sid), PerAccount)))
        {
            LogNotSent(logger, what, account.SamAccountName, "too many notices for this account in the last hour");
            return false;
        }

        try
        {
            await sender.SendAsync(destination, message, cancellationToken);
            LogSent(logger, what, account.SamAccountName, destination.Kind);
            return true;
        }
        catch (PushSendException ex)
        {
            LogNotSent(logger, what, account.SamAccountName, ex.Message);
            return false;
        }
    }

    [LoggerMessage(EventId = 6420, Level = LogLevel.Information, Message = "{Account} was sent a notice ({What}) through {Kind}.")]
    private static partial void LogSent(ILogger logger, string what, string account, PushChannelKind kind);

    [LoggerMessage(EventId = 6421, Level = LogLevel.Warning, Message = "A notice ({What}) to the push channel of {Account} wasn't sent: {Reason}.")]
    private static partial void LogNotSent(ILogger logger, string what, string account, string reason);
}
