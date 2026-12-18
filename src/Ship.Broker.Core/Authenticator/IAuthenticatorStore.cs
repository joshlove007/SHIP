namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// Keeps a user's authenticator (one opaque value per user, in SHIP's or PWM's format). The broker picks the store from
/// <see cref="AuthenticatorPolicy.Storage"/>. Values are never logged.
/// </summary>
public interface IAuthenticatorStore
{
    AuthenticatorStorage Storage { get; }

    /// <summary>The stored value, or null when the user has none. Reads with the broker's own rights.</summary>
    Task<string?> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken);

    /// <summary>
    /// Replaces the stored value, or removes it when <paramref name="value"/> is null. <paramref name="actingAs"/> is whose
    /// rights the change uses where the store has rights of its own (the directory): the user for their own authenticator,
    /// an admin when resetting someone else's.
    /// </summary>
    Task<AuthenticatorWriteOutcome> WriteAsync(DirectoryAccount account, string? value, DirectoryAccount actingAs, CancellationToken cancellationToken);
}
