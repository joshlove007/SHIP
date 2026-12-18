namespace Ship.Broker.Core.Authenticator;

/// <summary>What <see cref="Authenticators.CheckAsync"/> found.</summary>
public enum AuthenticatorCheck
{
    /// <summary>A current code from the app, not used before.</summary>
    Code,

    /// <summary>An unused recovery code, now marked used.</summary>
    RecoveryCode,

    /// <summary>Not a current code or an unused recovery code.</summary>
    Wrong,

    /// <summary>A right code that was already used (each works once).</summary>
    Replayed,

    /// <summary>A right recovery code, but marking it used failed, so it wasn't accepted.</summary>
    NotSaved,
}
