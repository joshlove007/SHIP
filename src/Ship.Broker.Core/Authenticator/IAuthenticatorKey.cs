namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// A secret only the broker holds, which encrypts authenticator secrets and keys the hashes of recovery codes
/// (<see cref="ShipOtpFormat"/>), wherever they are stored. On a DC it is a DPAPI-protected file; losing it means users set
/// up their authenticators again (an admin resets them).
/// </summary>
public interface IAuthenticatorKey
{
    ReadOnlyMemory<byte> Value { get; }

    /// <summary>For Settings. Reading it never creates the key.</summary>
    AuthenticatorKeyStatus Status => new(false, null);
}

