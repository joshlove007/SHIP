namespace Ship.Broker.Core.SecureAccount;

/// <summary>
/// Where the host keeps the "Wasn't me" link state: which links were used (so each works once). Hosts register one before
/// the broker core; without it, used links are remembered in memory only.
/// </summary>
/// <param name="UsedLinksPath">The file that lists used links, or null to keep them in memory.</param>
/// <param name="Secure">Runs on the file after each save (for example to apply its permissions again).</param>
public sealed record SecureLinkStorage(string? UsedLinksPath, Action<string>? Secure = null)
{
    public static SecureLinkStorage InMemory { get; } = new(UsedLinksPath: null);
}
