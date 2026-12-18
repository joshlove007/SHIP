namespace Ship.Broker.Core.Authenticator;

/// <summary>The format an authenticator is stored in.</summary>
public enum OtpFormat
{
    /// <summary>SHIP's own: the secret encrypted with the broker's key, recovery codes as keyed hashes (<see cref="ShipOtpFormat"/>).</summary>
    Ship,

    /// <summary>PWM's (<see cref="PwmOtpFormat"/>): the secret readable, recovery codes as salted digests.</summary>
    Pwm,
}
