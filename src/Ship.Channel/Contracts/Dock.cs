namespace Ship.Channel;

/// <summary>Operations for docking SHIP into a home portal (the Dock protocol, OwnWaters-Dock protocol.md).</summary>
public static class DockOperations
{
    /// <summary>No payload → <see cref="DockHostsResult"/>. Anonymous: the portal needs it for every framed page's CSP.</summary>
    public const string GetHosts = "dock.hosts";

    /// <summary>
    /// <see cref="DockStatusRequest"/> → <see cref="DockStatusResult"/>: account status for a paired host's page (Dock status
    /// reads), read as the signed-in person. Accounts they may not see or manage are left out, never refused.
    /// </summary>
    public const string Status = "dock.status";

    /// <summary>
    /// <see cref="DockAdoptTabRequest"/> → <see cref="SettingsUpdateResult"/>: a paired host's tab follows the one its welcome
    /// gave (Dock §9.1), only while the admin left it at the default. Changes nothing else, so it needs no click pass and no
    /// new step-up (unlike a change to which portals may show SHIP).
    /// </summary>
    public const string AdoptTab = "dock.adoptTab";
}

/// <summary>Payload of <see cref="DockOperations.AdoptTab"/>: the paired host (as the portal checked it) and the tab.</summary>
public sealed record DockAdoptTabRequest(SessionRequest Session, string Origin, string Tab);

/// <summary>Payload of <see cref="DockOperations.Status"/>.</summary>
/// <param name="Self">The signed-in person's own account; <paramref name="Ids"/> is then empty.</param>
/// <param name="Ids">Accounts by objectGUID, at most <see cref="DockStatusRequest.MaxIds"/>.</param>
/// <param name="Manage">Whether the host asking may show the admin console (its pairing and the frame scope); without it only <paramref name="Self"/> answers.</param>
public sealed record DockStatusRequest(SessionRequest Session, bool Self, IReadOnlyList<Guid> Ids, bool Manage)
{
    public const int MaxIds = 100;
}

/// <summary>The status of the accounts the person may see, in no particular order.</summary>
public sealed record DockStatusResult(IReadOnlyList<DockAccountStatus> Users)
{
    /// <summary>
    /// Whether SHIP offers any second factor at sign-in (C12 <c>mfaAvailable</c>): authenticator apps that sign-in asks for,
    /// which passkeys can stand in for as the second step. False when none, so a host shows one warning instead of everyone's
    /// missing MFA. Null when unknown: the Authenticator settings can't be used, or a broker from before it.
    /// </summary>
    public bool? MfaAvailable { get; init; }
}

/// <summary>One account's status, as the Dock protocol's status read returns it (§8.4). Null means unknown.</summary>
/// <param name="PasswordNeverExpires">The password never expires (then <paramref name="PasswordExpiresAt"/> is null).</param>
/// <param name="Protected">adminCount=1 or a member of a protected group: changes happen in SHIP itself.</param>
public sealed record DockAccountStatus(
    Guid Id,
    bool Locked,
    DateTimeOffset? LockedUntil,
    bool Disabled,
    DateTimeOffset? PasswordExpiresAt,
    bool PasswordNeverExpires,
    bool MustChangePassword,
    bool? RecoveryReady,
    bool? MfaEnrolled,
    DateTimeOffset? LastSignIn,
    bool Protected);

/// <summary>The home portals (Dock hosts) paired with SHIP in the broker policy's <c>Dock</c> section.</summary>
public sealed record DockHostsResult(IReadOnlyList<DockHostGrant> Hosts);

/// <summary>What SHIP allows one Dock host.</summary>
/// <param name="Origin">The host's canonical origin.</param>
/// <param name="Capabilities">The Dock capabilities SHIP approved for it.</param>
/// <param name="DirectorySearch">Whether its search may cover the directory (users, groups, devices), not only SHIP's pages.</param>
/// <param name="AllowConsole">Whether it may show the admin console (and the helpdesk), within <c>Ship__Hosting__FrameScope</c>.</param>
/// <param name="AccountPages">
/// Whether it may show the pages that take a password (sign-in, change, forgot, register, set) and, with
/// <paramref name="AllowConsole"/>, the admin pages that set someone else's password and most of Settings. Missing means false.
/// </param>
public sealed record DockHostGrant(string Origin, string Name, IReadOnlyList<string> Capabilities, bool DirectorySearch, bool AllowConsole, bool AccountPages = false)
{
    /// <summary>The surfaces SHIP approved for it (Dock 1.1 §8.3), which count only with the <c>surfaces</c> capability. Missing means none.</summary>
    public IReadOnlyList<string> Surfaces { get; init; } = [];

    /// <summary>
    /// Everything SHIP does works inside it, with <paramref name="AllowConsole"/> and <paramref name="AccountPages"/> too.
    /// The broker's policy has it off unless an admin turned it on; missing (a broker from before it) means false.
    /// </summary>
    public bool FullApp { get; init; }

    /// <summary>
    /// With <see cref="FullApp"/>, the words SHIP shows on its trust pages inside this host, so a copy stands out. Only ever
    /// rendered into SHIP's own pages for its admins; never sent to the host (no Dock message, address or title).
    /// </summary>
    public string? SecurityPhrase { get; init; }

    /// <summary>Whether SHIP shows its banner with the phrase inside this host. Missing (a broker from before it) means true.</summary>
    public bool ShowSecurityPhrase { get; init; } = true;

    /// <summary>Opening a SHIP page goes to this host's SHIP tab instead. Missing means false.</summary>
    public bool OpenInside { get; init; }

    /// <summary>SHIP's tab, as a path on <see cref="Origin"/>. Missing means <c>/tab/SHIP</c>.</summary>
    public string? Tab { get; init; }
}
