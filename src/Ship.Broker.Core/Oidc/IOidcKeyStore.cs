using System.Security.Cryptography;

namespace Ship.Broker.Core.Oidc;

/// <summary>
/// Where the provider's signing keys are kept. On a DC: RSA keys in the machine key store, created non-exportable, so the
/// private half never leaves the broker (not even to the broker's own files), plus a small state file saying which key is
/// current, announced or retiring. Nowhere in direct LDAP mode (<see cref="IsAvailable"/> is false), so no key exists there.
/// </summary>
public interface IOidcKeyStore
{
    /// <summary>Whether this host can keep a signing key at all. False in direct LDAP mode: the provider is refused there.</summary>
    bool IsAvailable { get; }

    /// <summary>Where the keys are, in words, for messages (for example "in the machine key store of DC1").</summary>
    string Location { get; }

    /// <summary>Where the state file is, for messages (its full path).</summary>
    string StateLocation { get; }

    /// <summary>The state file's text, or null when there's none yet. Throws <see cref="IOException"/> or <see cref="UnauthorizedAccessException"/> when it's there but can't be read.</summary>
    string? ReadState();

    /// <summary>Replaces the state file in one step.</summary>
    void WriteState(string text);

    /// <summary>Creates a new RSA-3072 signing key whose private half can't be exported, and returns its name.</summary>
    string CreateKey();

    /// <summary>
    /// The key with this name, or null when it doesn't exist (any more). Throws <see cref="CryptographicException"/> when it
    /// can't be opened, or the name can't be one of this store's keys. The caller disposes it.
    /// </summary>
    RSA? OpenKey(string name);

    /// <summary>Deletes the key with this name; nothing when it doesn't exist.</summary>
    void DeleteKey(string name);
}

/// <summary>No signing key at all: direct LDAP mode, or any host that doesn't add a key store. The provider is refused.</summary>
internal sealed class UnavailableOidcKeyStore : IOidcKeyStore
{
    public bool IsAvailable => false;

    public string Location => "nowhere (direct LDAP mode)";

    public string StateLocation => Location;

    public string? ReadState() => throw Refused();

    public void WriteState(string text) => throw Refused();

    public string CreateKey() => throw Refused();

    public RSA? OpenKey(string name) => throw Refused();

    public void DeleteKey(string name) => throw Refused();

    private static InvalidOperationException Refused() => new("This SHIP has no place for a signing key, so it can't be an OpenID Connect provider.");
}
