namespace Ship.Broker.Core.Updates;

/// <summary>
/// What a broker trusts when it updates itself: the repository its releases come from and the public keys that sign their
/// manifests. Both are compiled in, so neither the portal nor the broker's policy can change them. See "Release signing keys"
/// in docs/development.md for how the keys are made, kept and rotated.
/// </summary>
public static class ReleaseKeys
{
    /// <summary>The only repository a broker downloads releases from (<c>owner/name</c>).</summary>
    public const string Repository = "joshlove007/SHIP";

    /// <summary>The <c>product</c> every broker manifest names.</summary>
    public const string Product = "ship-broker";

    /// <summary>
    /// The public halves (PEM, SubjectPublicKeyInfo, ECDSA P-256) of the release key and its spare. A manifest signed by
    /// either is accepted. Empty until the keys are made: until then the broker can't update itself and says so, and the
    /// portal keeps offering the command to paste.
    /// </summary>
    /// <remarks>
    /// To pin them, paste the two blocks <c>deploy/new-release-key.ps1</c> printed, for example:
    /// <code>
    /// """
    /// -----BEGIN PUBLIC KEY-----
    /// MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...
    /// -----END PUBLIC KEY-----
    /// """,
    /// </code>
    /// </remarks>
    public static IReadOnlyList<string> Pinned { get; } =
    [
    ];

    /// <summary>Whether any key is pinned, so a signed release can be checked at all.</summary>
    public static bool AreSet => Pinned.Count > 0;
}
