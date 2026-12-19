namespace Ship.Broker.Core.AdminLockout;

/// <summary>
/// The directory side of a user's sign-ins and lockouts: the domain controllers, the sign-in attributes each one keeps for
/// itself, and their Security logs. It only moves raw values: which DCs are asked, what the values mean, which events are about
/// the user and what's shown is decided in the core.
/// </summary>
public interface ISignInActivityDirectory
{
    /// <summary>
    /// The domain's DCs (the nTDSDSA objects under CN=Sites in the configuration partition that hold this domain, and their
    /// server objects' dNSHostName, when a DC computer account in the domain has that name), with the one named by the domain's fSMORoleOwner as the PDC emulator. Read with the broker's
    /// rights, as every authenticated user can. Null when they can't be read.
    /// </summary>
    Task<DomainControllerList?> ListDomainControllersAsync(CancellationToken cancellationToken);

    /// <summary>
    /// <paramref name="attributes"/> of the user with this objectGUID as <paramref name="domainController"/> has them, as
    /// text, read with the broker's rights (these attributes aren't confidential, and the core only asks for a user the admin
    /// can see). Null when that DC doesn't have the user (yet). Throws when the DC can't be reached.
    /// </summary>
    Task<IReadOnlyDictionary<string, string>?> ReadSignInAttributesAsync(
        DomainController domainController, Guid user, IReadOnlyList<string> attributes, CancellationToken cancellationToken);

    /// <summary>
    /// Whether the admin's own Windows logon (S4U) is in Administrators or Event Log Readers, the groups the Security log lets
    /// read it. On a DC those are the domain's built-in groups, the same on every DC.
    /// </summary>
    Task<SecurityLogAccess> SecurityLogAccessAsync(DirectoryAccount admin, CancellationToken cancellationToken);

    /// <summary>
    /// The events <paramref name="query"/> (a structured event log query built by the core) selects in
    /// <paramref name="domainController"/>'s Security log, newest first, in pages: at most <paramref name="maxEvents"/>, stopping
    /// once <paramref name="timeLimit"/> is up. On this DC it reads as the admin (S4U), so the log's own permissions decide;
    /// on another one, where an S4U logon can't sign in, with the broker's rights, once <see cref="SecurityLogAccessAsync"/>
    /// said the admin may read it.
    /// </summary>
    Task<SecurityLogRead> ReadSecurityLogAsync(
        DirectoryAccount admin, DomainController domainController, string query, int maxEvents, TimeSpan timeLimit, CancellationToken cancellationToken);
}

/// <summary>A domain controller of this domain.</summary>
/// <param name="Name">Its DNS name.</param>
/// <param name="IsPdc">It holds the PDC emulator role.</param>
/// <param name="IsLocal">It's the DC the broker runs on.</param>
public sealed record DomainController(string Name, bool IsPdc, bool IsLocal);

/// <summary>The domain's DCs.</summary>
/// <param name="PdcKnown">Which one is the PDC emulator could be read.</param>
public sealed record DomainControllerList(IReadOnlyList<DomainController> Items, bool PdcKnown);

/// <summary>Whether the admin may read the Security log.</summary>
public enum SecurityLogAccess
{
    Allowed,
    Denied,
    Unknown,
}

public enum SecurityLogStatus
{
    Read,
    AccessDenied,
    Unreachable,
    Failed,
}

/// <summary>One Security log event: its ID, when it was written, and its EventData values by name, as text.</summary>
public sealed record SecurityEvent(int Id, DateTimeOffset Time, IReadOnlyDictionary<string, string> Data);

/// <summary>What reading one DC's Security log gave.</summary>
/// <param name="Truncated">It stopped at the most events or the time limit, so there may be older ones.</param>
/// <param name="Problem">What went wrong, for the event log (never shown to the admin as is).</param>
public sealed record SecurityLogRead(SecurityLogStatus Status, IReadOnlyList<SecurityEvent> Events, bool Truncated, string? Problem = null);
