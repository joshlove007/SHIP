using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Channel;

namespace Ship.Broker.Core.Notifications;

/// <summary>
/// What features call after a change an account's owner should hear about. It only queues the notice (if the policy has it
/// on); <see cref="NotificationWorker"/> looks up the addresses and sends it in the background, so nothing about a notice
/// can slow down or fail the change itself. While the Notifications section can't be used, no notices are queued.
/// </summary>
public sealed partial class SecurityNotices(
    NotificationOutbox queue, IOptionsMonitor<NotificationsPolicy> policy, TimeProvider timeProvider, ILogger<SecurityNotices> logger)
{
    /// <summary>Tells the owner of <paramref name="account"/> about a change they made themselves (from the request's address).</summary>
    public void ByOwner(SecurityEvent kind, DirectoryAccount account, BrokerRequest request, string? browser = null)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(request);
        Queue(kind, account.Sid, account.SamAccountName, request.ClientAddress, admin: null, browser);
    }

    /// <summary>Tells the owner of an account the directory locked it.</summary>
    public void Locked(LockedAccount account)
    {
        ArgumentNullException.ThrowIfNull(account);
        Queue(SecurityEvent.AccountLocked, account.Sid, account.SamAccountName, clientAddress: null, admin: null, browser: null);
    }

    /// <summary>Tells the owner of an account an admin changed (the admin's own address isn't passed on).</summary>
    public void ByAdmin(SecurityEvent kind, string sid, string samAccountName, DirectoryAccount admin)
    {
        ArgumentNullException.ThrowIfNull(admin);
        Queue(kind, sid, samAccountName, clientAddress: null, admin.DisplayName, browser: null);
    }

    /// <summary>
    /// Tells the owner of an account the helpdesk changed, naming the helpdesk user. For a password the owner set with a
    /// helpdesk link, <paramref name="request"/> is the owner's own and its address is passed on; otherwise it isn't.
    /// </summary>
    public void ByHelpdesk(SecurityEvent kind, string sid, string samAccountName, DirectoryAccount helpdesk, BrokerRequest? request = null)
    {
        ArgumentNullException.ThrowIfNull(helpdesk);
        Queue(kind, sid, samAccountName, request?.ClientAddress, helpdesk.DisplayName, browser: null, byHelpdesk: true);
    }

    /// <summary>After the owner changed their own details in My profile: a notice for a changed recovery email or mobile phone.</summary>
    public void ContactChanged(DirectoryAccount account, BrokerRequest request, IEnumerable<string> attributes)
    {
        ArgumentNullException.ThrowIfNull(attributes);
        foreach (var attribute in attributes.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (string.Equals(attribute, ProfileAttributes.RecoveryEmail, StringComparison.OrdinalIgnoreCase))
            {
                ByOwner(SecurityEvent.RecoveryEmailChanged, account, request);
            }
            else if (string.Equals(attribute, ProfileAttributes.Mobile, StringComparison.OrdinalIgnoreCase))
            {
                ByOwner(SecurityEvent.MobileChanged, account, request);
            }
        }
    }

    private void Queue(SecurityEvent kind, string sid, string samAccountName, string? clientAddress, string? admin, string? browser, bool byHelpdesk = false)
    {
        if (policy.CurrentOrNull() is not { } current)
        {
            LogSectionUnusable(logger, kind, samAccountName);
            return;
        }

        if (current.IsOn(kind) && BrokerRequestsAddress(clientAddress) is var address)
        {
            var actor = Operations.AuditScope.CurrentActor is { Name: { } name, Sid: { } actorSid } ? (name, actorSid) : ((string, string)?)null;
            queue.TryEnqueue(new SecurityNotice(kind, sid, samAccountName, timeProvider.GetUtcNow(), address, admin, browser, byHelpdesk, actor));
        }
    }

    // The router only lets valid addresses through; anything else (a request built in code) simply has no address.
    private static string? BrokerRequestsAddress(string? address) =>
        Operations.BrokerRequests.IsValidClientAddress(address) ? address : null;

    [LoggerMessage(EventId = 6204, Level = LogLevel.Warning, Message = "No security notice ({Kind}) for {Account}: the Notifications section of the policy can't be used.")]
    private static partial void LogSectionUnusable(ILogger logger, SecurityEvent kind, string account);
}
