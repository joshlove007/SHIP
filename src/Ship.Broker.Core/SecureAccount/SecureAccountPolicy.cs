using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.SecureAccount;

/// <summary>
/// The <c>SecureAccount</c> section of the broker policy (<c>policy.json</c> on the DC): the "Wasn't me" links in security
/// emails. A link signs the account out of SHIP everywhere and tells the person to change their password. Links go to the
/// portal's address set under Notifications (<c>Notifications:PortalAddress</c>); without it emails have no link.
/// </summary>
/// <example>
/// <code>
/// "SecureAccount": {
///   "Enabled": true,
///   "LinkLifetime": "7.00:00:00"
/// }
/// </code>
/// </example>
[SettingsSection("Wasn't me links", Description = "A link in security emails (password changed or reset, recovery email changed, new sign-in and the like) that signs the account out of SHIP everywhere when someone didn't make the change. It points to the portal address set under Notifications.", Order = 48)]
public sealed class SecureAccountPolicy
{
    public const string SectionName = "SecureAccount";

    /// <summary>Whether security emails carry a link and links can be used. Needs <c>Notifications:PortalAddress</c>. Default: on.</summary>
    [Display(Name = "Add a \"Wasn't me\" link to security emails", Description = "Needs the portal address under Notifications. Turning it off also stops links already sent from working.", Order = 10)]
    public bool Enabled { get; set; } = true;

    /// <summary>How long a link works after the email was sent. Each link works once. Default: 7 days.</summary>
    [Display(Name = "Links work for", Description = "After the email was sent. Each link works once.", Order = 30)]
    [Range(typeof(TimeSpan), "01:00:00", "30.00:00:00", ErrorMessage = "Choose between 1 hour and 30 days.")]
    public TimeSpan LinkLifetime { get; set; } = TimeSpan.FromDays(7);
}
