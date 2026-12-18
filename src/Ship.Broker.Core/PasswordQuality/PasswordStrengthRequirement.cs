using System.ComponentModel.DataAnnotations;

namespace Ship.Broker.Core.PasswordQuality;

/// <summary>The weakest password the broker accepts (<see cref="PasswordRulesPolicy.MinimumStrength"/>), on the strength meter's scale.</summary>
public enum PasswordStrengthRequirement
{
    /// <summary>The meter is only guidance.</summary>
    [Display(Name = "Don't require one")]
    Off = 0,

    [Display(Name = "Weak or better")]
    Weak = 1,

    [Display(Name = "Fair or better")]
    Fair = 2,

    [Display(Name = "Good or better")]
    Good = 3,

    [Display(Name = "Strong")]
    Strong = 4,
}
