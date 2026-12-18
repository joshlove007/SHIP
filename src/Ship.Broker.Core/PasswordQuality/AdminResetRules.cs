using System.ComponentModel.DataAnnotations;

namespace Ship.Broker.Core.PasswordQuality;

/// <summary>How the password rules apply to admin resets (<see cref="PasswordRulesPolicy.AdminResets"/>).</summary>
public enum AdminResetRules
{
    /// <summary>Admin resets only follow the domain's rules.</summary>
    [Display(Name = "Don't check")]
    Off,

    /// <summary>The admin is told what the password breaks and may go ahead; the event log records it.</summary>
    [Display(Name = "Warn, and let the admin go ahead")]
    Warn,

    /// <summary>Like everyone else.</summary>
    [Display(Name = "Enforce")]
    Enforce,
}
