using System.ComponentModel.DataAnnotations;

namespace Ship.Broker.Core.Recovery;

/// <summary>What someone who has proven who they are may do through recovery.</summary>
public enum RecoveryAllows
{
    /// <summary>
    /// Choose a new password, or only clear a lockout and keep the password. Unlocking alone is offered while
    /// <see cref="RecoveryProfile.UnlockOnReset"/> is on: with it off, recovery never clears a lockout.
    /// </summary>
    [Display(Name = "Reset the password, or just unlock")]
    PasswordOrUnlock,

    [Display(Name = "Reset the password only")]
    PasswordOnly,

    /// <summary>Clear a lockout and nothing else; the password can't be reset this way.</summary>
    [Display(Name = "Unlock only")]
    UnlockOnly,
}
