namespace Ship.Channel;

/// <summary>
/// A user's sign-ins and lockouts across the domain controllers, in the directory admin console: the real last sign-in
/// (lastLogon isn't replicated, so every DC is asked) with bad password counts and lockout times per DC, and where failed
/// sign-ins and lockouts come from, read from the Security log. Every call takes the admin's session; neither is offered in
/// direct LDAP mode.
/// </summary>
public static class AdminLockoutOperations
{
    /// <summary><see cref="AdminUserRequest"/> → <see cref="AdminSignInActivity"/>.</summary>
    public const string SignIns = "admin.users.signIns";

    /// <summary><see cref="AdminLockoutSearchRequest"/> → <see cref="AdminLockoutReport"/>. Reading the Security log needs Event Log Readers or Administrators.</summary>
    public const string FindSources = "admin.users.lockoutSources";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to sign-ins and lockouts.</summary>
public static class AdminLockoutErrorCodes
{
    /// <summary>The AdminLockout section of the broker policy turns these off.</summary>
    public const string Disabled = "admin_lockout_disabled";

    /// <summary>The admin can't read the Security log (not in Event Log Readers or Administrators), or SHIP can't tell.</summary>
    public const string SecurityLogDenied = "admin_security_log_denied";

    /// <summary>The domain controllers, or which one is the PDC emulator, couldn't be found.</summary>
    public const string DomainControllersUnknown = "admin_domain_controllers_unknown";

    /// <summary>Too many Security log searches are running right now.</summary>
    public const string Busy = "admin_lockout_busy";
}

/// <summary>One domain controller's view of a user's sign-ins.</summary>
/// <param name="Name">The DC's DNS name.</param>
/// <param name="IsPdc">It holds the PDC emulator role, which hears about every bad password and every lockout.</param>
/// <param name="Problem">Why it couldn't be read (unreachable, timed out, the user isn't there yet); null when it was.</param>
/// <param name="LastLogon">lastLogon on this DC: its last sign-in there, never replicated.</param>
/// <param name="BadPasswordCount">badPwdCount on this DC.</param>
/// <param name="LockoutTime">
/// lockoutTime on this DC: when the account was last locked out. It stays after the lockout duration runs out, so it doesn't
/// say the account is locked now; null when it's 0 (never locked out, or unlocked since).
/// </param>
public sealed record AdminDomainControllerSignIn(
    string Name,
    bool IsPdc,
    string? Problem,
    DateTimeOffset? LastLogon,
    int? BadPasswordCount,
    DateTimeOffset? BadPasswordTime,
    DateTimeOffset? LockoutTime);

/// <summary>A user's sign-ins and lockouts across the domain controllers.</summary>
/// <param name="LastSignIn">The newest lastLogon of all the DCs that answered; null when none has one.</param>
/// <param name="LastSignInDomainController">The DC that one came from.</param>
/// <param name="LastLogonTimestamp">lastLogonTimestamp: replicated, but only updated every 9 to 14 days.</param>
/// <param name="DomainControllers">Each DC asked, the PDC emulator first; some may have a <see cref="AdminDomainControllerSignIn.Problem"/>.</param>
/// <param name="MoreDomainControllers">There are more DCs than SHIP asks (50), so the newest sign-in may be on one it didn't.</param>
/// <param name="Hidden">Attributes the broker policy hides from the console, so they aren't shown.</param>
/// <param name="LookbackHours">How far back a lockout search looks at most (AdminLockout:LookbackHours).</param>
public sealed record AdminSignInActivity(
    Guid UserId,
    DateTimeOffset? LastSignIn,
    string? LastSignInDomainController,
    DateTimeOffset? LastLogonTimestamp,
    IReadOnlyList<AdminDomainControllerSignIn> DomainControllers,
    bool MoreDomainControllers,
    IReadOnlyList<string> Hidden,
    int LookbackHours);

/// <summary>Payload of <see cref="AdminLockoutOperations.FindSources"/>.</summary>
/// <param name="Target">The user's objectGUID or SID, as returned in an earlier result.</param>
/// <param name="Hours">How many hours back to look, 1 to AdminLockout:LookbackHours; null for that maximum.</param>
public sealed record AdminLockoutSearchRequest(SessionRequest Session, string Target, int? Hours = null);

/// <summary>What one event in the Security log says happened.</summary>
public enum AdminLockoutEventKind
{
    /// <summary>4740: the account was locked out.</summary>
    LockedOut,

    /// <summary>A wrong password (4771 with 0x18, 4776 or 4625 with 0xC000006A).</summary>
    WrongPassword,

    /// <summary>Tried while the account was locked out or disabled.</summary>
    WhileLocked,

    /// <summary>Another failure, such as an expired password or a time restriction.</summary>
    OtherFailure,
}

/// <summary>Where failed sign-ins come from: a computer's name, an IP address, or unknown.</summary>
public enum AdminLockoutSourceKind
{
    Computer,
    Address,
    Unknown,
}

/// <summary>One failed sign-in or lockout.</summary>
/// <param name="DomainController">The DC whose Security log has it.</param>
/// <param name="Detail">What happened in plain words, such as "Kerberos pre-authentication: wrong password".</param>
public sealed record AdminLockoutEvent(DateTimeOffset Time, AdminLockoutEventKind Kind, string DomainController, string Detail);

/// <summary>Failed sign-ins and lockouts from one computer or address.</summary>
/// <param name="Source">The computer's name or the IP address; "Unknown" when Windows didn't record it.</param>
/// <param name="Hint">A plain guess at what it is, such as an old saved password on a phone.</param>
/// <param name="Recent">The newest of its events, newest first (at most 20).</param>
public sealed record AdminLockoutSource(
    string Source,
    AdminLockoutSourceKind Kind,
    int Lockouts,
    int WrongPasswords,
    int WhileLocked,
    int OtherFailures,
    DateTimeOffset FirstSeen,
    DateTimeOffset LastSeen,
    IReadOnlyList<string> DomainControllers,
    string Hint,
    IReadOnlyList<AdminLockoutEvent> Recent);

/// <summary>How reading one DC's Security log went.</summary>
/// <param name="Events">Events read there that matched the user.</param>
/// <param name="Truncated">It stopped at the most events or the time limit, so older ones may be missing.</param>
/// <param name="Problem">Why it couldn't be read (or only partly); null when it was.</param>
public sealed record AdminLockoutLogRead(string Name, bool IsPdc, int Events, bool Truncated, string? Problem);

/// <summary>Where a user's failed sign-ins and lockouts come from.</summary>
/// <param name="Sources">Grouped by computer or address, those with lockouts and the most wrong passwords first (at most 50).</param>
/// <param name="MoreSources">How many more sources there were than listed.</param>
/// <param name="Logs">Each DC whose Security log was read, or tried.</param>
/// <param name="Truncated">Some logs stopped at the most events or the time limit, so older events may be missing.</param>
/// <param name="MoreDomainControllers">
/// Every DC was to be read, but the domain has more than SHIP asks (50), so some DCs' Security logs weren't read.
/// </param>
public sealed record AdminLockoutReport(
    Guid UserId,
    int Hours,
    DateTimeOffset From,
    DateTimeOffset To,
    IReadOnlyList<AdminLockoutSource> Sources,
    int MoreSources,
    IReadOnlyList<AdminLockoutLogRead> Logs,
    int EventsRead,
    bool Truncated,
    int MaxEvents,
    bool MoreDomainControllers = false);
