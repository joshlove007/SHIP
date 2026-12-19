using Microsoft.Extensions.Options;
using Ship.Broker.Core.Notifications;

namespace Ship.Broker.Core.Mail;

/// <summary>
/// The address people use to reach SHIP, for links in emails: <c>Notifications:PortalAddress</c>. While the Notifications
/// section can't be used for another reason (a reminder setting that breaks its rules, say), the address as written still
/// counts when it passes its own rules, so links in emails that don't depend on that section (resets, "Wasn't me") stay. A
/// <c>MailTemplates:PortalAddress</c> saved before that was the one place still counts when there's no address (it's
/// obsolete), under the same rules. Never throws: a refused section only means no address, never a failed email.
/// </summary>
public sealed class PortalAddress(IOptionsMonitor<NotificationsPolicy> notifications, IOptionsMonitor<MailTemplatesPolicy> templates, WrittenPolicy written)
{
    /// <summary>The address with a trailing slash, ready for relative links, or null when none is set or usable.</summary>
    public Uri? Current => FromNotifications ?? FromTemplates;

    /// <summary>
    /// What <see cref="Current"/> would be once <paramref name="change"/> (a new <see cref="NotificationsPolicy"/> or
    /// <see cref="MailTemplatesPolicy"/>, already valid on its own) is saved; <see cref="Current"/> for anything else.
    /// </summary>
    public Uri? After(object change) => change switch
    {
        NotificationsPolicy saved => saved.Portal ?? FromTemplates,
        MailTemplatesPolicy saved => FromNotifications ?? Parse(saved.EffectivePortalAddress),
        _ => Current,
    };

    private Uri? FromNotifications =>
        notifications.CurrentOrNull() is { } usable
            ? usable.Portal
            : Parse(written.Setting(NotificationsPolicy.SectionName, nameof(NotificationsPolicy.PortalAddress)).Text);

    private Uri? FromTemplates => Parse(templates.CurrentOrNull()?.EffectivePortalAddress);

    private static Uri? Parse(string? address) =>
        !string.IsNullOrWhiteSpace(address) && NotificationsPolicy.PortalAddressProblem(address) is null &&
        Uri.TryCreate(address.Trim().TrimEnd('/') + "/", UriKind.Absolute, out var uri)
            ? uri
            : null;
}
