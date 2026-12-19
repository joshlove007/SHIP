using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.PasswordPolicies;

/// <summary>
/// The <c>PasswordPolicies</c> section of the broker policy: what the directory admin console may do with fine-grained
/// password policies (Password Settings Objects), and whether people see their own one when they change their password.
/// Active Directory's own permissions still decide for each admin (by default only Domain Admins may read or change PSOs).
/// </summary>
/// <example>
/// <code>
/// "PasswordPolicies": {
///   "AllowChanges": true,
///   "ShowOwnPolicy": true
/// }
/// </code>
/// </example>
[SettingsSection("Password policies", Description = "Fine-grained password policies in the directory admin console, and the rules people see when they change their password. Active Directory's own permissions still apply.", Order = 15)]
public sealed class PasswordPoliciesPolicy
{
    public const string SectionName = "PasswordPolicies";

    /// <summary>
    /// Lets admins create, change and delete fine-grained password policies and choose who they apply to, as themselves
    /// (with a recent sign-in). When off, the Password policies page only shows them. Default: on.
    /// </summary>
    [Display(Name = "Change password policies", Description = "Lets admins create, change and delete fine-grained password policies and choose who they apply to, with a recent sign-in. Active Directory's own permissions still decide (by default only Domain Admins can). When off, the Password policies page only shows them.", Order = 10)]
    public bool AllowChanges { get; set; } = true;

    /// <summary>
    /// When someone changes their password while signed in, the checklist shows the rules of the fine-grained password
    /// policy that applies to them (read with the broker's rights, since people can't read policies themselves), without its
    /// name. The helpdesk's generated passwords and typed-password checklist follow the policy of the user being helped, read
    /// the same way. When off, everyone sees the domain's rules; the domain controller checks the real ones either way. Default: on.
    /// </summary>
    [Display(Name = "Show people their own password rules", Description = "When someone signed in changes their password, the checklist shows the rules of the fine-grained password policy that applies to them (read by the broker, without the policy's name). The helpdesk's new passwords follow the policy of the user they help the same way. When off, everyone sees the domain's rules. The domain controller checks the real ones either way.", Order = 20)]
    public bool ShowOwnPolicy { get; set; } = true;
}
