namespace Ship.Broker.Core.Authenticator;

/// <summary>A user's stored authenticator: none, one SHIP can use, or one it can't read (damaged, unknown format, or encrypted by PWM).</summary>
public sealed record AuthenticatorRead(AuthenticatorRecord? Record, bool Unreadable)
{
    public static AuthenticatorRead None { get; } = new(null, false);

    public static AuthenticatorRead Damaged { get; } = new(null, true);

    /// <summary>Something is stored, readable or not.</summary>
    public bool IsSet => Record is not null || Unreadable;

    /// <summary>Overwrites the secret in memory; what else was read (set up, when, codes left) stays usable.</summary>
    public void Wipe() => Record?.Wipe();
}
