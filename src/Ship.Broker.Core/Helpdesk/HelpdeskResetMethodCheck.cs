using Microsoft.Extensions.Options;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// Refuses a change that leaves the helpdesk resetting passwords only with set-password links while there's no address for
/// links (no <c>Notifications:PortalAddress</c>, and no obsolete <see cref="HelpdeskPolicy.SetPasswordLinkAddress"/> or
/// <c>MailTemplates:PortalAddress</c>): the helpdesk would be offered resets it can't do. That's a Helpdesk change turning
/// the other ways off, or a Notifications or MailTemplates change taking the address away from a helpdesk that only has
/// links. The policy classes can't tell on their own, as the address and the helpdesk are in different sections.
/// </summary>
public sealed class HelpdeskResetMethodCheck(PortalAddress portal, IOptionsMonitor<HelpdeskPolicy> helpdesk) : ISettingsCheck
{
    public Task<IReadOnlyList<SettingFieldError>> CheckAsync(SettingsChange change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);
        IReadOnlyList<SettingFieldError> errors = change.Policy switch
        {
            HelpdeskPolicy policy when OnlyLinks(policy) && policy.LinkAddress(portal.Current) is null =>
                [new SettingFieldError(nameof(HelpdeskPolicy.AllowGeneratedPassword),
                    "Password resets need a way to reach the user. Set-password links need the portal address under Notifications, so set that, or allow generated or typed passwords.")],
            NotificationsPolicy or MailTemplatesPolicy when helpdesk.CurrentOrNull() is { } current && OnlyLinks(current) &&
                current.LinkAddress(portal.Current) is not null && current.LinkAddress(portal.After(change.Policy)) is null =>
                [new SettingFieldError(change.Policy is NotificationsPolicy ? nameof(NotificationsPolicy.PortalAddress) : nameof(MailTemplatesPolicy.PortalAddress),
                    "The helpdesk resets passwords only with set-password links, which need this address. Keep it, or allow generated or typed passwords under Helpdesk first.")],
            _ => [],
        };
        return Task.FromResult(errors);
    }

    private static bool OnlyLinks(HelpdeskPolicy policy) =>
        policy is { Enabled: true, AllowPasswordReset: true, AllowGeneratedPassword: false, AllowTypedPassword: false };
}