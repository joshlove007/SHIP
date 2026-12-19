using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.AdminLockout;

/// <summary>
/// The <c>AdminLockout</c> section of the broker policy: a user's sign-ins across the domain controllers and the lockout
/// source finder in the directory admin console.
/// </summary>
/// <example>
/// <code>
/// "AdminLockout": {
///   "Enabled": true,
///   "LookbackHours": 24,
///   "MaxEvents": 5000,
///   "AllDomainControllers": false
/// }
/// </code>
/// </example>
[SettingsSection("Sign-ins and lockouts", Description = "A user's real last sign-in, bad passwords and lockouts on every domain controller, and finding where lockouts come from in the Security log. Reading the Security log needs Event Log Readers or Administrators.", Order = 19)]
public sealed class AdminLockoutPolicy
{
    public const string SectionName = "AdminLockout";

    /// <summary>Shows a user's sign-ins on every DC and lets admins search for where lockouts come from. Default: on.</summary>
    [Display(Name = "Sign-ins and lockouts on the user page", Description = "Asks every domain controller for a user's last sign-in, bad password count and lockout time, and lets admins search the Security log for where lockouts come from.", Order = 10)]
    public bool Enabled { get; set; } = true;

    /// <summary>How many hours back a lockout search looks at most. Default: 24.</summary>
    [Display(Name = "Hours to look back", Description = "How far back a lockout search looks in the Security log, at most. Admins can choose less.", Order = 20)]
    [Range(1, 168)]
    public int LookbackHours { get; set; } = 24;

    /// <summary>
    /// The most Security log events one search keeps and looks at, across all the DCs it reads (one more per DC may be fetched
    /// to tell whether there were more). Default: 5000.
    /// </summary>
    [Display(Name = "Most events per search", Description = "The most Security log events one search looks at, newest first, across all the domain controllers it reads.", Order = 30)]
    [Range(100, 50000)]
    public int MaxEvents { get; set; } = 5000;

    /// <summary>Reads the Security log of every DC rather than only the PDC emulator's. Default: off.</summary>
    [Display(Name = "Search every domain controller", Description = "Reads the Security log of every domain controller, not only the PDC emulator's. The PDC emulator records every lockout; the others add failed sign-ins they handled themselves.", Order = 40)]
    public bool AllDomainControllers { get; set; }
}
