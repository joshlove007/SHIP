using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// The <c>Admin</c> section of the broker policy (<c>policy.json</c> on the DC): who may use the directory admin console,
/// and how careful it is.
/// </summary>
/// <example>
/// <code>
/// "Admin": {
///   "Group": "SHIP Admins",
///   "ProtectedActionMaxSignInAge": "00:15:00",
///   "AllowProtectedAccounts": true
/// }
/// </code>
/// </example>
[SettingsSection("Directory admin", Description = "Who may use the directory admin console and these settings, and how careful SHIP is with sensitive changes.", Order = 10)]
public sealed class AdminPolicy
{
    public const string SectionName = "Admin";

    /// <summary>
    /// The AD group (sAMAccountName or distinguished name) whose members, directly or through nested groups, may use the
    /// console. Default: none, which switches the console off.
    /// </summary>
    [Display(Name = "Admin group", Description = "Members, including members of nested groups, may use the directory admin console and Settings. Everything they do still runs with their own Active Directory permissions.", Order = 10)]
    [SettingEditor(SettingEditor.Group)]
    [MaxLength(256)]
    public string? Group { get; set; }

    /// <summary>
    /// Password resets, and any action on a protected account (adminCount=1), need a session that signed in at most this
    /// long ago. Older sessions are sent back through sign-in first. Default: 15 minutes.
    /// </summary>
    [Display(Name = "Recent sign-in for sensitive changes", Description = "Password resets, changes to protected accounts and changes to these settings need a sign-in at most this old. Older sessions are sent through sign-in again first.", Order = 20)]
    [Range(typeof(TimeSpan), "00:01:00", "08:00:00", ErrorMessage = "Choose between 1 minute and 8 hours.")]
    public TimeSpan ProtectedActionMaxSignInAge { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>Lets admins act on protected accounts (adminCount=1) at all. AD's own permissions still apply. Default: on.</summary>
    [Display(Name = "Allow changes to protected accounts", Description = "Accounts with adminCount=1, such as members of Domain Admins. Active Directory's own permissions still apply.", Order = 30)]
    public bool AllowProtectedAccounts { get; set; } = true;

    public bool ConsoleEnabled => !string.IsNullOrWhiteSpace(Group);
}
