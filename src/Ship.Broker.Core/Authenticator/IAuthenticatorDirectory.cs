using Ship.Broker.Core.Profile;

namespace Ship.Broker.Core.Authenticator;

/// <summary>Directory calls for authenticators kept in an attribute on the user (<see cref="AuthenticatorStorage.DirectoryAttribute"/>).</summary>
public interface IAuthenticatorDirectory
{
    /// <summary>Every value of <paramref name="attribute"/> on the user, read with the broker's rights (the attribute should be confidential).</summary>
    Task<IReadOnlyList<string>> ReadAuthenticatorAsync(DirectoryAccount account, string attribute, CancellationToken cancellationToken);

    /// <summary>
    /// Replaces <paramref name="attribute"/> with <paramref name="value"/> (or removes it when null), as
    /// <paramref name="actingAs"/> through S4U when <paramref name="writeAs"/> is <see cref="WriteAs.User"/>, else with the broker's rights.
    /// </summary>
    Task<DirectoryWriteOutcome> WriteAuthenticatorAsync(
        DirectoryAccount account, string attribute, string? value, DirectoryAccount actingAs, WriteAs writeAs, CancellationToken cancellationToken);
}
