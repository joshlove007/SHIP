using System.ComponentModel.DataAnnotations;

namespace Ship.Broker.Core.Authenticator;

/// <summary>Who signing in asks for a code from an authenticator app (<see cref="AuthenticatorPolicy.SignIn"/>).</summary>
public enum AuthenticatorSignIn
{
    /// <summary>Never at sign-in. Authenticators can still be set up for password recovery.</summary>
    [Display(Name = "Never")]
    Off,

    /// <summary>Everyone who has set one up.</summary>
    [Display(Name = "Everyone who has set one up")]
    Optional,

    /// <summary>Everyone who has set one up; admins must set one up.</summary>
    [Display(Name = "Required for admins")]
    RequiredForAdmins,

    /// <summary>Everyone must set one up.</summary>
    [Display(Name = "Required for everyone")]
    RequiredForEveryone,
}
