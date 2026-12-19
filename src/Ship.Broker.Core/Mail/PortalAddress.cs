using Microsoft.Extensions.Options;
using Ship.Broker.Core.Notifications;

namespace Ship.Broker.Core.Mail;

/// <summary>
/// The address people use to reach SHIP, for links in emails: <c>Notifications:PortalAddress</c>. A
/// <c>MailTemplates:PortalAddress</c> saved before that was the one place still counts when Notifications has none (it's
/// obsolete), as long as it passes the same rules. Read with <c>CurrentOrNull</c>, so a refused section only means no
/// address, never a failed email.
/// </summary>
public sealed class PortalAddress(IOptionsMonitor<NotificationsPolicy> notifications, IOptionsMonitor<MailTemplatesPolicy> templates)
{
    /// <summary>The address with a trailing slash, ready for relative links, or null when none is set or usable.</summary>
    public Uri? Current => notifications.CurrentOrNull()?.Portal ?? Obsolete(templates.CurrentOrNull()?.EffectivePortalAddress);

    private static Uri? Obsolete(string? address) =>
        address is not null && NotificationsPolicy.PortalAddressProblem(address) is null && Uri.TryCreate(address.Trim().TrimEnd('/') + "/", UriKind.Absolute, out var uri)
            ? uri
            : null;
}
