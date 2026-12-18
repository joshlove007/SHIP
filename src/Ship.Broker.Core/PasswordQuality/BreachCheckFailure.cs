using System.ComponentModel.DataAnnotations;

namespace Ship.Broker.Core.PasswordQuality;

/// <summary>What happens to a new password when the breach check can't be done (<see cref="PasswordRulesPolicy.WhenBreachCheckFails"/>).</summary>
public enum BreachCheckFailure
{
    /// <summary>Accept it (the other rules still apply) and log that it wasn't checked.</summary>
    [Display(Name = "Allow the password and log it")]
    Allow,

    /// <summary>Refuse it, so nobody gets a password that wasn't checked.</summary>
    [Display(Name = "Refuse the password")]
    Refuse,
}
