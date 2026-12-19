using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// Refuses a Helpdesk change whose only way to reset a password is a set-password link while there's no address for links
/// (no <c>Notifications:PortalAddress</c>, and no obsolete <see cref="HelpdeskPolicy.SetPasswordLinkAddress"/>): the helpdesk
/// would be offered resets it can't do. The policy class can't tell on its own, as the address is another section's.
/// </summary>
public sealed class HelpdeskResetMethodCheck(PortalAddress portal) : ISettingsCheck
{
    public Task<IReadOnlyList<SettingFieldError>> CheckAsync(SettingsChange change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);
        IReadOnlyList<SettingFieldError> errors =
            change.Policy is HelpdeskPolicy { Enabled: true, AllowPasswordReset: true, AllowGeneratedPassword: false, AllowTypedPassword: false } policy &&
            policy.LinkAddress(portal.Current) is null
                ? [new SettingFieldError(nameof(HelpdeskPolicy.AllowGeneratedPassword),
                    "Password resets need a way to reach the user. Set-password links need the portal address under Notifications, so set that, or allow generated or typed passwords.")]
                : [];
        return Task.FromResult(errors);
    }
}
