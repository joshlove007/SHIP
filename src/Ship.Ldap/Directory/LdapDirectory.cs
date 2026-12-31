using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.People;
using Ship.Broker.Core.Registration;
using Ship.Core.Directory;
using Ship.Ldap.Client;
using Ship.Ldap.Filters;

namespace Ship.Ldap.Directory;

/// <summary>
/// The directory over plain LDAP, for direct LDAP mode: Active Directory, Samba AD or OpenLDAP, reached with a service
/// account. It serves the same interfaces as the broker's ActiveDirectory class, so Ship.Broker.Core makes the same
/// decisions in both modes. This file holds what every feature shares: the session, account lookups, identifiers, groups
/// and the schema differences between flavors.
/// </summary>
/// <remarks>
/// Without a broker there is no S4U, so nothing can run as the signed-in user. Every call runs with the service account's
/// rights (<see cref="AsServiceAccount"/>), and writes the broker would make as the user are refused here
/// (<see cref="Ship.Broker.Core.Profile.DirectoryWriteOutcome.InsufficientRights"/>) so that Ship.Broker.Core falls back to its
/// explicit allow-lists. The service account itself is never treated as a SHIP account.
/// </remarks>
internal sealed partial class LdapDirectory : IAccountDirectory
{
    private const int AccountDisabled = 0x2;
    private const int NormalAccount = 0x200;
    private const int DontExpirePassword = PasswordFlags.DontExpirePassword;
    private const int MaxGroupDepth = 10;
    private const int MaxGroups = 2000;

    private readonly LdapConnectionSettings _settings;
    private readonly ILdapConnector _connector;
    private readonly IOptionsMonitor<RegistrationPolicy> _registration;
    private readonly IOptionsMonitor<DirectLdapPolicy> _policy;
    private readonly IOptionsMonitor<AdminPolicy> _admin;
    private readonly TimeProvider _time;
    private readonly ILogger<LdapDirectory> _logger;
    private readonly AppAccountRecords _appAccounts;
    private volatile ServiceAccountIdentity? _serviceAccount;
    private long _serviceAccountRetryAt;
    private volatile UniqueMemberIndex? _uniqueMembers;
    private readonly Lock _uniqueMembersGate = new();
    private Task<UniqueMemberIndex>? _uniqueMembersRefresh;
    private int _uniqueMemberScans;
    private readonly bool _ad;
    private readonly bool _objects;
    private readonly string _dnsDomain;
    private readonly Lock _suffixGate = new();
    private (string[] Suffixes, DateTimeOffset NextRead) _forestSuffixes = ([], DateTimeOffset.MinValue);
    private bool _suffixReadFailed;

    public LdapDirectory(
        LdapConnectionSettings settings,
        ILdapConnector connector,
        IOptionsMonitor<RegistrationPolicy> registration,
        IOptionsMonitor<DirectLdapPolicy> policy,
        IOptionsMonitor<AdminPolicy> admin,
        LdapHostOptions host,
        TimeProvider time,
        ILogger<LdapDirectory> logger,
        AppAccountRecords appAccounts)
    {
        _settings = settings;
        _connector = connector;
        _registration = registration;
        _policy = policy;
        _admin = admin;
        _time = time;
        _logger = logger;
        _appAccounts = appAccounts;
        _ad = settings.IsActiveDirectory;
        _objects = _ad && host.LimitedObjects;
        _dnsDomain = settings.DnsDomain ?? settings.Server;
    }

    private string BaseDn => _settings.BaseDn;

    private string LoginAttribute => _ad ? "sAMAccountName" : "uid";

    private string PrincipalAttribute => _ad ? "userPrincipalName" : "mail";

    private string UsersFilter => _ad ? AdminDirectoryText.AllUsersFilter : OpenLdapFilter.Users.ToString();

    private string GroupsFilter => _ad ? "(objectCategory=group)" : OpenLdapFilter.Groups.ToString();

    private string[] IdentityAttributes => _ad ? ["objectGUID", "objectSid", "userAccountControl"] : ["entryUUID", "pwdAccountLockedTime"];

    private string[] AccountAttributes => _ad
        ? ["objectGUID", "objectSid", "sAMAccountName", "userPrincipalName", "displayName", "userAccountControl", "memberOf"]
        : ["entryUUID", "uid", "mail", "displayName", "cn", "pwdAccountLockedTime"];

    public Task<DirectoryAccount?> FindByLoginAsync(string login, CancellationToken cancellationToken) =>
        AsServiceAccount(async session => await FindUserByLoginAsync(session, login, AccountAttributes, cancellationToken) is { } entry ? await ToSignInAccountAsync(session, entry, cancellationToken) : null, cancellationToken);

    public Task<DirectoryAccount?> FindBySidAsync(string sid, CancellationToken cancellationToken) =>
        AsServiceAccount(async session => await FindUserBySidAsync(session, sid, AccountAttributes, cancellationToken) is { } entry ? await ToSignInAccountAsync(session, entry, cancellationToken) : null, cancellationToken);

    public Task<PersonNames> ReadNamesAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        AsServiceAccount(async session => await FindUserBySidAsync(session, account.Sid, ["givenName", "sn"], cancellationToken) is { } entry
            ? new PersonNames(entry.Text("givenName"), entry.Text("sn"))
            : new PersonNames(null, null), cancellationToken);

    /// <summary>
    /// Runs <paramref name="action"/> on a session bound as the service account. In direct LDAP mode this is the only
    /// identity there is, so each feature file says what limits its use.
    /// </summary>
    private async Task<T> AsServiceAccount<T>(Func<ILdapSession, Task<T>> action, CancellationToken cancellationToken)
    {
        using var session = await _connector.OpenAsync(cancellationToken);
        await KnowServiceAccountAsync(session, cancellationToken);
        return await action(session);
    }

    private async Task AsServiceAccount(Func<ILdapSession, Task> action, CancellationToken cancellationToken)
    {
        using var session = await _connector.OpenAsync(cancellationToken);
        await KnowServiceAccountAsync(session, cancellationToken);
        await action(session);
    }

    /// <summary>The one user whose login name or principal name is <paramref name="login"/>, or null.</summary>
    private async Task<LdapEntry?> FindUserByLoginAsync(ILdapSession session, string login, string[] attributes, CancellationToken cancellationToken)
    {
        if (LoginName.Normalize(login) is not { } normalized || normalized != login)
        {
            return null;
        }

        var escaped = LdapFilter.Escape(login);
        var terms = $"({LoginAttribute}={escaped})({PrincipalAttribute}={escaped})";
        if (login.Contains('@', StringComparison.Ordinal) && LoginName.LookupKey(login, await UpnSuffixesAsync(session, cancellationToken)) is var name && name.Length != login.Length)
        {
            terms += $"({LoginAttribute}={LdapFilter.Escape(name)})";
        }

        var requested = attributes.Contains(PrincipalAttribute, StringComparer.OrdinalIgnoreCase) ? attributes : [.. attributes, PrincipalAttribute];
        var entries = (await session.SearchAsync(BaseDn, LdapScope.Subtree, $"(&{UsersFilter}(|{terms}))", requested, 3, cancellationToken))
            .Where(entry => !IsServiceAccount(entry))
            .ToList();
        if (entries.Count > 1)
        {
            // As for Windows sign-in, an explicit principal name wins over a login name that looks the same.
            entries = [.. entries.Where(entry => string.Equals(entry.Text(PrincipalAttribute), login, StringComparison.OrdinalIgnoreCase))];
        }

        return entries.Count == 1 ? entries[0] : null;
    }

    /// <summary>The user with this SID (for OpenLDAP, the stand-in <see cref="SidText"/> makes), or null.</summary>
    private async Task<LdapEntry?> FindUserBySidAsync(ILdapSession session, string sid, string[] attributes, CancellationToken cancellationToken)
    {
        string? filter = null;
        if (_ad && SidText.ToBytes(sid) is { } bytes)
        {
            filter = $"(&{UsersFilter}(objectSid={Escape(bytes)}))";
        }
        else if (!_ad && SidText.EntryUuidOf(sid) is { } id)
        {
            filter = $"(&{UsersFilter}{IdFilter(id)})";
        }

        return filter is null ? null : await FindOneAsync(session, filter, attributes, cancellationToken);
    }

    private async Task<LdapEntry?> FindUserByIdAsync(ILdapSession session, Guid id, string[] attributes, CancellationToken cancellationToken) =>
        await FindOneAsync(session, $"(&{UsersFilter}{IdFilter(id)})", attributes, cancellationToken);

    /// <summary>The one entry under the base DN matching <paramref name="filter"/>, or null. Never the service account.</summary>
    private async Task<LdapEntry?> FindOneAsync(ILdapSession session, string filter, string[] attributes, CancellationToken cancellationToken)
    {
        var entries = await session.SearchAsync(BaseDn, LdapScope.Subtree, filter, attributes, 2, cancellationToken);
        return entries.Count == 1 && !IsServiceAccount(entries[0]) ? entries[0] : null;
    }

    /// <summary>The entry at <paramref name="distinguishedName"/> if it matches <paramref name="filter"/>, or null when it doesn't or isn't there.</summary>
    private static async Task<LdapEntry?> ReadAsync(ILdapSession session, string distinguishedName, string filter, string[] attributes, CancellationToken cancellationToken)
    {
        try
        {
            var entries = await session.SearchAsync(distinguishedName, LdapScope.Base, filter, attributes, 1, cancellationToken);
            return entries.Count == 1 ? entries[0] : null;
        }
        catch (LdapResultException ex) when (ex.ResultCode is LdapResultCodes.NoSuchObject or LdapResultCodes.InvalidDnSyntax or LdapResultCodes.Referral)
        {
            return null;
        }
    }

    /// <summary>The service account as the directory has it: its DN as the server writes it, and its objectGUID / entryUUID and SID.</summary>
    private sealed record ServiceAccountIdentity(string DistinguishedName, Guid? Id, string? Sid);

    /// <summary>
    /// Reads the service account's own entry once (retried every few minutes until it works), so it's recognized by its
    /// identifiers too, not only by a DN that could be written another way.
    /// </summary>
    private async Task KnowServiceAccountAsync(ILdapSession session, CancellationToken cancellationToken)
    {
        var now = _time.GetUtcNow().UtcTicks;
        if (_serviceAccount is not null || now < Interlocked.Read(ref _serviceAccountRetryAt))
        {
            return;
        }

        try
        {
            if (await ReadAsync(session, _settings.BindDn, "(objectClass=*)", _ad ? ["objectGUID", "objectSid"] : ["entryUUID"], cancellationToken) is { } entry)
            {
                _serviceAccount = new ServiceAccountIdentity(entry.DistinguishedName, TryReadId(entry), TryReadSid(entry));
                return;
            }
        }
        catch (LdapResultException)
        {
            // Recognized by its DN until it can be read.
        }

        Interlocked.Exchange(ref _serviceAccountRetryAt, now + TimeSpan.FromMinutes(5).Ticks);
    }

    /// <summary>
    /// Whether this is the service account, which is never treated as a SHIP account: the DN SHIP binds with or the one the
    /// server gave for it, compared in canonical form (<see cref="LdapDn.Normalize"/>), so other ways of escaping or
    /// spacing it don't hide it.
    /// </summary>
    private bool IsServiceAccount(string distinguishedName) =>
        LdapDn.AreEqual(distinguishedName, _settings.BindDn) || (_serviceAccount is { } service && LdapDn.AreEqual(distinguishedName, service.DistinguishedName));

    /// <summary>Like <see cref="IsServiceAccount(string)"/>, also by the entry's objectGUID (entryUUID) when it was read.</summary>
    private bool IsServiceAccount(LdapEntry entry) =>
        IsServiceAccount(entry.DistinguishedName) || (_serviceAccount?.Id is { } id && TryReadId(entry) == id);

    /// <summary>Like <see cref="IsServiceAccount(string)"/>, also by the account's SID (OpenLDAP: its stand-in).</summary>
    private bool IsServiceAccount(DirectoryAccount account) =>
        IsServiceAccount(account.DistinguishedName) || (_serviceAccount?.Sid is { } sid && string.Equals(account.Sid, sid, StringComparison.OrdinalIgnoreCase));

    private Guid? TryReadId(LdapEntry entry)
    {
        try
        {
            return ReadId(entry);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
        {
            return null;
        }
    }

    private string? TryReadSid(LdapEntry entry)
    {
        try
        {
            return ReadSid(entry);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>An equality test on the entry's unique id: objectGUID in Active Directory, entryUUID in OpenLDAP.</summary>
    private string IdFilter(Guid id) => _ad ? $"(objectGUID={Escape(id.ToByteArray())})" : $"(entryUUID={id:D})";

    private Guid ReadId(LdapEntry entry) => _ad
        ? new Guid(entry.FirstBytes("objectGUID") ?? throw new InvalidOperationException("The entry has no objectGUID."))
        : Guid.TryParse(entry.Text("entryUUID"), out var id) ? id : throw new InvalidOperationException("The entry has no entryUUID.");

    private string ReadSid(LdapEntry entry) => _ad
        ? SidText.FromBytes(entry.FirstBytes("objectSid") ?? throw new InvalidOperationException("The entry has no objectSid."))
          ?? throw new InvalidOperationException("The entry's objectSid isn't a SID.")
        : SidText.StandInFor(ReadId(entry));

    // Active Directory and Samba accounts always have userAccountControl: one that can't be read counts as disabled.
    private bool IsEnabled(LdapEntry entry) => _ad
        ? UserAccountControl(entry) is { } flags && (flags & AccountDisabled) == 0
        : entry.Text("pwdAccountLockedTime") != OpenLdapFilter.PermanentLock;

    /// <summary>Locked by too many wrong passwords (not disabled). OpenLDAP needs the ppolicy overlay for this.</summary>
    private bool IsLockedOut(LdapEntry entry)
    {
        if (!_ad)
        {
            return entry.Text("pwdAccountLockedTime") is { } locked && locked != OpenLdapFilter.PermanentLock;
        }

        // The computed flag knows about the lockout duration; lockoutTime alone stays set after a lockout has timed out.
        const int lockedOutFlag = 0x10;
        return AccountAttributeText.ComputedFlags(entry.Text("msDS-User-Account-Control-Computed")) is { } computed
            ? (computed & lockedOutFlag) != 0
            : AccountAttributeText.LockoutTimeSaysLocked(entry.Text("lockoutTime"));
    }

    private DirectoryAccount ToAccount(LdapEntry entry)
    {
        var login = entry.Text(LoginAttribute) ?? throw new InvalidOperationException($"The account has no {LoginAttribute}.");
        var principal = entry.Text(PrincipalAttribute) ?? $"{login}@{_dnsDomain}";
        var display = entry.Text("displayName") ?? (_ad ? null : entry.Text("cn")) ?? login;
        return new DirectoryAccount(ReadSid(entry), login, principal, display, entry.DistinguishedName, IsEnabled(entry), TryReadId(entry));
    }

    /// <summary>
    /// The attribute this directory uses for one SHIP knows by its Active Directory name, or null when it has none. The
    /// recovery email is <see cref="DirectLdapPolicy.RecoveryEmailAttribute"/>.
    /// </summary>
    private string? Map(string attribute)
    {
        if (string.Equals(attribute, "otherMailbox", StringComparison.OrdinalIgnoreCase))
        {
            return _policy.CurrentValue.RecoveryEmailAttribute is { Length: > 0 } configured ? configured : _ad ? "otherMailbox" : null;
        }

        if (_ad)
        {
            return attribute;
        }

        return attribute.ToLowerInvariant() switch
        {
            "samaccountname" => "uid",
            "userprincipalname" => "mail",
            "department" => "departmentNumber",
            "company" => "o",
            "whencreated" => "createTimestamp",
            _ => attribute,
        };
    }

    /// <summary>The attributes to request for these SHIP names: each one's counterpart, without those that have none.</summary>
    private string[] MapAll(IEnumerable<string> attributes) => [.. attributes.Select(Map).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase)];

    private string[] Texts(LdapEntry entry, string attribute) => Map(attribute) is { } mapped ? entry.Texts(mapped) : [];

    private string? Text(LdapEntry entry, string attribute) => Texts(entry, attribute).FirstOrDefault();

    /// <summary>
    /// <paramref name="filter"/> (built by Ship.Broker.Core for Active Directory) in this directory's schema. Active Directory
    /// and Samba take it as it is; for OpenLDAP it's rewritten, with in-chain group tests resolved to their nested groups.
    /// </summary>
    private async Task<string> FilterAsync(ILdapSession session, string filter, CancellationToken cancellationToken)
    {
        if (_ad)
        {
            return filter;
        }

        var parsed = LdapFilterParser.Parse(filter);
        var members = new Dictionary<string, LdapFilterNode>(StringComparer.OrdinalIgnoreCase);
        foreach (var group in OpenLdapFilter.InChainGroups(parsed).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            members[group] = await MembersInChainAsync(session, group, cancellationToken);
        }

        return OpenLdapFilter.Translate(parsed, Map, members).ToString();
    }

    /// <summary>
    /// OpenLDAP: a filter matching exactly the members of <paramref name="groupDn"/>, members of nested groups included:
    /// <c>entryDN</c> for those named by DN (member, uniqueMember) and <c>uid</c> for posixGroup's memberUid. Found by
    /// following the groups themselves, so it works for every group class and without the memberOf overlay. Refused (an
    /// exception) when the group isn't there or has more members than a filter should carry.
    /// </summary>
    private async Task<LdapFilterNode> MembersInChainAsync(ILdapSession session, string groupDn, CancellationToken cancellationToken)
    {
        const int maxMembers = 2000;
        var people = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var uids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var gidNumbers = new HashSet<string>(StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { LdapDn.Normalize(groupDn) };
        var level = new List<string> { groupDn };
        for (var depth = 0; level.Count > 0; depth++)
        {
            if (depth >= MaxGroupDepth)
            {
                throw new NotSupportedException($"The groups nested in {groupDn} go deeper than {MaxGroupDepth} levels.");
            }

            var groups = await GroupsNamedAsync(session, level, ["member", "uniqueMember", "memberUid", "objectClass", "gidNumber"], cancellationToken);
            if (depth == 0 && groups.Count == 0)
            {
                throw new NotSupportedException($"The group {groupDn} wasn't found.");
            }

            uids.UnionWith(groups.SelectMany(group => group.Texts("memberUid")));
            // A posixGroup's members include every account whose gidNumber (its POSIX primary group) is the group's.
            foreach (var posix in groups.Where(group => group.Texts("objectClass").Contains("posixGroup", StringComparer.OrdinalIgnoreCase)))
            {
                var gids = posix.Texts("gidNumber");
                if (gids.Length != 1 || !IsPosixId(gids[0]))
                {
                    throw new NotSupportedException($"The posixGroup {posix.DistinguishedName} has no single gidNumber, so who has it as their primary group can't be told.");
                }

                gidNumbers.Add(gids[0].Trim());
            }

            var named = groups.SelectMany(group => group.Texts("member").Concat(group.Texts("uniqueMember").Select(WithoutUniqueId)))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (named.FirstOrDefault(dn => !LdapConnectionSettings.IsDistinguishedName(dn)) is { } odd)
            {
                // A member that can't be read as a DN can't be left out quietly: it may be someone the filter must match.
                throw new NotSupportedException($"A member of the groups nested in {groupDn} isn't a distinguished name ({odd}).");
            }

            var nested = (await GroupsNamedAsync(session, named, ["cn"], cancellationToken)).Select(group => LdapDn.Normalize(group.DistinguishedName)).ToHashSet(StringComparer.OrdinalIgnoreCase);
            level = [.. named.Where(dn => nested.Contains(LdapDn.Normalize(dn)) && seen.Add(LdapDn.Normalize(dn)))];
            people.UnionWith(named.Where(dn => !nested.Contains(LdapDn.Normalize(dn))));
            if (people.Count + uids.Count + gidNumbers.Count > maxMembers)
            {
                throw new NotSupportedException($"The group {groupDn} has more than {maxMembers} members.");
            }
        }

        return new OrFilter([
            .. people.Select(dn => LdapFilterNode.Equal("entryDN", dn)),
            .. uids.Select(uid => LdapFilterNode.Equal("uid", uid)),
            .. gidNumbers.Select(gid => LdapFilterNode.Equal("gidNumber", gid)),
        ]);
    }

    /// <summary>
    /// OpenLDAP: the uniqueMember values that an equality search for a bare DN can't find. A value may carry an optional
    /// unique identifier (<c>dn#'0101'B</c>), and uniqueMemberMatch then wants the identifier too, so those are indexed here
    /// by their DN part (canonical). Values that can't be read that way are kept as <see cref="Unclear"/> text; they only
    /// matter for the DNs they could name (<see cref="GroupsNaming"/>). Not <see cref="Complete"/> when the scan stopped
    /// at <see cref="MaxUniqueMemberValues"/> or timed out: then nobody's membership can be told.
    /// </summary>
    private sealed record UniqueMemberIndex(Dictionary<string, List<LdapEntry>> ByMember, List<string> Unclear, DateTimeOffset Until, bool Complete = true);

    /// <summary>How long the index is used before it's read again. Plain DN memberships are always searched live.</summary>
    internal static readonly TimeSpan UniqueMemberIndexLifetime = TimeSpan.FromSeconds(60);

    /// <summary>The most uniqueMember values one scan reads; past that, membership is unknown for everyone (event 3213).</summary>
    internal const int MaxUniqueMemberValues = 1_000_000;

    private static readonly TimeSpan UniqueMemberScanTimeout = TimeSpan.FromMinutes(2);

    /// <summary>
    /// The index, kept for <see cref="UniqueMemberIndexLifetime"/>. One scan at a time: callers arriving while it runs wait
    /// for that one (giving up on their own cancellation without stopping it), so many requests at once (anonymous recovery
    /// lookups included) never start many scans. A scan that fails isn't kept, so the next caller starts a new one.
    /// </summary>
    private Task<UniqueMemberIndex> UniqueMemberIndexAsync(CancellationToken cancellationToken)
    {
        Task<UniqueMemberIndex> refresh;
        lock (_uniqueMembersGate)
        {
            if (_uniqueMembers is { } cached && cached.Until > _time.GetUtcNow())
            {
                return Task.FromResult(cached);
            }

            if (_uniqueMembersRefresh is not { IsCompleted: false })
            {
                Interlocked.Increment(ref _uniqueMemberScans);
                _uniqueMembersRefresh = Task.Run(ScanUniqueMembersAsync, CancellationToken.None);
            }

            refresh = _uniqueMembersRefresh;
        }

        return refresh.WaitAsync(cancellationToken);
    }

    /// <summary>How many scans have started (for tests).</summary>
    internal int UniqueMemberScans => Volatile.Read(ref _uniqueMemberScans);

    /// <summary>
    /// Reads every group's uniqueMember values page by page on a connection of its own, keeping only those with a '#'
    /// (the rest an equality search finds), up to <see cref="MaxUniqueMemberValues"/>.
    /// </summary>
    private async Task<UniqueMemberIndex> ScanUniqueMembersAsync()
    {
        var byMember = new Dictionary<string, List<LdapEntry>>(StringComparer.OrdinalIgnoreCase);
        var unclear = new List<string>();
        var values = 0;
        var complete = true;
        using var timeout = new CancellationTokenSource(UniqueMemberScanTimeout);
        try
        {
            using var session = await _connector.OpenAsync(timeout.Token);
            await session.SearchEachAsync(BaseDn, LdapScope.Subtree, $"(&{GroupsFilter}(uniqueMember=*))", ["entryUUID", "cn", "uniqueMember"], group =>
            {
                LdapEntry? named = null;
                foreach (var bytes in group.Bytes("uniqueMember"))
                {
                    if (++values > MaxUniqueMemberValues)
                    {
                        complete = false;
                        return false;
                    }

                    if (Array.IndexOf(bytes, (byte)'#') >= 0)
                    {
                        // Only what's needed to name the group later, not its (possibly long) member list.
                        named ??= new LdapEntry(group.DistinguishedName, group.AttributeNames
                            .Where(name => !name.Equals("uniqueMember", StringComparison.OrdinalIgnoreCase))
                            .ToDictionary(name => name, group.Bytes, StringComparer.OrdinalIgnoreCase));
                        Classify(System.Text.Encoding.UTF8.GetString(bytes), named, byMember, unclear);
                    }
                    else if (!LdapConnectionSettings.IsDistinguishedName(System.Text.Encoding.UTF8.GetString(bytes)))
                    {
                        unclear.Add(System.Text.Encoding.UTF8.GetString(bytes));
                    }
                }

                return true;
            }, timeout.Token);
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested)
        {
            complete = false;
        }

        if (!complete)
        {
            LogUniqueMembersUnreadable(_logger, MaxUniqueMemberValues, (int)UniqueMemberScanTimeout.TotalMinutes);
            // Not kept: the next caller tries again.
            return new UniqueMemberIndex([], [], DateTimeOffset.MinValue, Complete: false);
        }

        var index = new UniqueMemberIndex(byMember, unclear, _time.GetUtcNow() + UniqueMemberIndexLifetime);
        _uniqueMembers = index;
        return index;
    }

    private static void Classify(string value, LdapEntry group, Dictionary<string, List<LdapEntry>> byMember, List<string> unclear)
    {
        var dn = WithoutUniqueId(value);
        if (dn.Length != value.Length && LdapConnectionSettings.IsDistinguishedName(dn))
        {
            var key = LdapDn.Normalize(dn);
            if (!byMember.TryGetValue(key, out var list))
            {
                byMember[key] = list = [];
            }

            list.Add(group);
        }
        else if (dn.Length != value.Length || !LdapConnectionSettings.IsDistinguishedName(value))
        {
            unclear.Add(dn);
        }
        else
        {
            // A DN with a # in it may be a member with a malformed identifier as well: unclear for the DN in front of it.
            unclear.Add(value[..value.LastIndexOf('#')]);
        }
    }

    /// <summary>
    /// The groups whose uniqueMember names <paramref name="distinguishedName"/> with an identifier; null when a value that
    /// can't be read could name it (its text starts with that DN), so its membership is unknown. Unclear values that can't
    /// be this DN don't matter.
    /// </summary>
    private static List<LdapEntry>? GroupsNaming(UniqueMemberIndex index, string distinguishedName)
    {
        if (!index.Complete)
        {
            return null;
        }

        var key = LdapDn.Normalize(distinguishedName);
        if (index.Unclear.Any(text => text.StartsWith(distinguishedName, StringComparison.OrdinalIgnoreCase) ||
                                      LdapDn.Normalize(text).StartsWith(key, StringComparison.OrdinalIgnoreCase)))
        {
            return null;
        }

        return index.ByMember.TryGetValue(key, out var groups) ? groups : [];
    }

    /// <summary>
    /// A uniqueMember value without its optional unique identifier (<c>cn=Ann,dc=example,dc=com#'0101'B</c>). Only a final
    /// <c>#'bits'B</c> is one; a <c>#</c> anywhere else belongs to the DN (<c>cn=Team #2,...</c>).
    /// </summary>
    internal static string WithoutUniqueId(string value) =>
        UniqueId().Match(value) is { Success: true } match ? value[..match.Index] : value;

    [System.Text.RegularExpressions.GeneratedRegex(@"#'[01]*'B\z", System.Text.RegularExpressions.RegexOptions.CultureInvariant)]
    private static partial System.Text.RegularExpressions.Regex UniqueId();

    /// <summary>OpenLDAP: the groups among <paramref name="distinguishedNames"/>, asked for in batches.</summary>
    private async Task<List<LdapEntry>> GroupsNamedAsync(ILdapSession session, IReadOnlyList<string> distinguishedNames, string[] attributes, CancellationToken cancellationToken)
    {
        var found = new List<LdapEntry>();
        foreach (var batch in distinguishedNames.Chunk(200))
        {
            var names = string.Concat(batch.Select(dn => LdapFilterNode.Equal("entryDN", dn).ToString()));
            found.AddRange(await session.SearchAsync(BaseDn, LdapScope.Subtree, $"(&{GroupsFilter}(|{names}))", attributes, batch.Length, cancellationToken));
        }

        return found;
    }
    /// <summary>A group named by sAMAccountName (cn in OpenLDAP) or distinguished name, read with <paramref name="attributes"/>; null when there's no such group.</summary>
    private async Task<LdapEntry?> FindGroupAsync(ILdapSession session, string group, string[] attributes, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(group))
        {
            return null;
        }

        group = group.Trim();
        if (PeopleDirectoryText.LooksLikeDn(group))
        {
            return LdapConnectionSettings.IsDistinguishedName(group) ? await ReadAsync(session, group, GroupsFilter, attributes, cancellationToken) : null;
        }

        var nameAttribute = _ad ? "sAMAccountName" : "cn";
        var entries = await session.SearchAsync(BaseDn, LdapScope.Subtree, $"(&{GroupsFilter}({nameAttribute}={LdapFilter.Escape(group)}))", attributes, 2, cancellationToken);
        return entries.Count == 1 ? entries[0] : null;
    }

    /// <summary>
    /// The groups the user is in, nested ones included, as SIDs (OpenLDAP: stand-ins) and DNs; null when they can't all be
    /// read. Active Directory computes them (tokenGroups, primary group included); for OpenLDAP SHIP follows member,
    /// uniqueMember and memberUid upwards. Nesting deeper than <see cref="MaxGroupDepth"/> levels or more than
    /// <see cref="MaxGroups"/> groups makes the list unknown (null), never a shorter list: a protected or recovery-profile
    /// group past the limit must not read as absent. Callers treat null as "can't tell" and refuse.
    /// </summary>
    private async Task<IReadOnlyList<(string Sid, string? Dn)>?> GroupsOfAsync(ILdapSession session, LdapEntry user, CancellationToken cancellationToken)
    {
        try
        {
            if (_ad)
            {
                return await TokenGroupsAsync(session, user, cancellationToken);
            }

            var groups = new List<(string, string?)>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var index = await UniqueMemberIndexAsync(cancellationToken);
            var frontier = new List<string> { user.DistinguishedName };
            var dn = LdapFilter.Escape(user.DistinguishedName);
            if (MemberUidTerms(user) is not { } byUid)
            {
                LogGroupsUnreadable(_logger, user.DistinguishedName, $"it has more than {MaxUidValues} uid values");
                return null;
            }

            if (await PosixPrimaryGroupTermsAsync(session, user, cancellationToken) is not { } byGid)
            {
                LogGroupsUnreadable(_logger, user.DistinguishedName, "its POSIX primary group (gidNumber) can't be read");
                return null;
            }

            var terms = $"(member={dn})(uniqueMember={dn}){byUid}{byGid}";
            for (var depth = 0; terms.Length > 0; depth++)
            {
                var found = await session.SearchAsync(BaseDn, LdapScope.Subtree, $"(&{GroupsFilter}(|{terms}))", ["entryUUID", "cn"], MaxGroups + 1, cancellationToken);
                var withId = new List<LdapEntry>();
                foreach (var member in frontier)
                {
                    if (GroupsNaming(index, member) is not { } named)
                    {
                        LogUniqueMembersUnknown(_logger, user.DistinguishedName, member);
                        return null;
                    }

                    withId.AddRange(named);
                }

                var level = found.Concat(withId).Where(group => seen.Add(LdapDn.Normalize(group.DistinguishedName))).ToList();
                if (level.Count == 0)
                {
                    break;
                }

                if (found.Count > MaxGroups || depth >= MaxGroupDepth || groups.Count + level.Count > MaxGroups)
                {
                    LogGroupsUnknown(_logger, user.DistinguishedName, MaxGroupDepth, MaxGroups);
                    return null;
                }

                groups.AddRange(level.Select(group => (SidText.StandInFor(ReadId(group)), (string?)group.DistinguishedName)));
                frontier = [.. level.Select(group => group.DistinguishedName)];
                terms = string.Concat(level.Select(group => LdapFilter.Escape(group.DistinguishedName)).Select(escaped => $"(member={escaped})(uniqueMember={escaped})"));
            }

            return groups;
        }
        catch (LdapResultException)
        {
            return null;
        }
    }

    /// <summary>
    /// Active Directory: tokenGroups, which the DC computes (nested groups and the primary group included). Reading it for
    /// other users needs the Windows Authorization Access Group; without that the attribute just comes back empty, so SHIP
    /// then asks for the groups whose members include the user in chain, plus the primary group. Null when neither works.
    /// </summary>
    private async Task<IReadOnlyList<(string Sid, string? Dn)>?> TokenGroupsAsync(ILdapSession session, LdapEntry user, CancellationToken cancellationToken)
    {
        var token = await ReadAsync(session, user.DistinguishedName, "(objectClass=*)", ["tokenGroups", "objectSid", "primaryGroupID"], cancellationToken);
        if (token is null)
        {
            return null;
        }

        if (token.Has("tokenGroups"))
        {
            var sids = token.Bytes("tokenGroups").Select(bytes => SidText.FromBytes(bytes)).ToList();
            if (sids.Any(value => value is null))
            {
                // A group left out would be a shorter list, not a complete one.
                LogGroupsUnreadable(_logger, user.DistinguishedName, "a tokenGroups value isn't a SID");
                return null;
            }

            return [.. sids.Select(value => (value!, (string?)null))];
        }

        var inChain = await session.SearchAsync(BaseDn, LdapScope.Subtree,
            $"(&(objectCategory=group)(member:{OpenLdapFilter.InChainRule}:={LdapFilter.Escape(user.DistinguishedName)}))", ["objectSid"], MaxGroups + 1, cancellationToken);
        if (inChain.Count > MaxGroups)
        {
            LogGroupsUnknown(_logger, user.DistinguishedName, MaxGroupDepth, MaxGroups);
            return null;
        }

        var found = inChain.Select(group => (Sid: SidText.FromBytes(group.FirstBytes("objectSid") ?? []), Dn: (string?)group.DistinguishedName)).ToList();
        if (found.Any(group => group.Sid is null))
        {
            LogGroupsUnreadable(_logger, user.DistinguishedName, "a group it's in has no objectSid the service account can read");
            return null;
        }

        var groups = found.Select(group => (group.Sid!, group.Dn)).ToList();
        // The primary group isn't in member (so not in the search above), and nor are the groups it's nested in: find it
        // by its SID and add it and everything it's in. Every account in Active Directory (and Samba) has one, so one that
        // can't be read, like anything else that can't be worked out, makes the groups unknown.
        if (token.Text("primaryGroupID") is not { } primary ||
            SidText.FromBytes(token.FirstBytes("objectSid") ?? []) is not { } sid ||
            !int.TryParse(primary, NumberStyles.None, CultureInfo.InvariantCulture, out _))
        {
            LogGroupsUnreadable(_logger, user.DistinguishedName, "its primary group can't be told");
            return null;
        }

        var primarySid = $"{sid[..sid.LastIndexOf('-')]}-{primary}";
        var primaryGroups = SidText.ToBytes(primarySid) is { } primaryBytes
            ? await session.SearchAsync(BaseDn, LdapScope.Subtree, $"(&(objectCategory=group)(objectSid={Escape(primaryBytes)}))", ["objectSid"], 2, cancellationToken)
            : [];
        if (primaryGroups.Count != 1)
        {
            LogGroupsUnreadable(_logger, user.DistinguishedName, $"its primary group ({primarySid}) wasn't found");
            return null;
        }

        var parents = await session.SearchAsync(BaseDn, LdapScope.Subtree,
            $"(&(objectCategory=group)(member:{OpenLdapFilter.InChainRule}:={LdapFilter.Escape(primaryGroups[0].DistinguishedName)}))", ["objectSid"], MaxGroups + 1, cancellationToken);
        groups.Add((primarySid, primaryGroups[0].DistinguishedName));
        foreach (var parent in parents)
        {
            if (SidText.FromBytes(parent.FirstBytes("objectSid") ?? []) is not { } parentSid)
            {
                LogGroupsUnreadable(_logger, user.DistinguishedName, "a group its primary group is in has no objectSid the service account can read");
                return null;
            }

            if (!groups.Any(group => string.Equals(group.Item1, parentSid, StringComparison.OrdinalIgnoreCase)))
            {
                groups.Add((parentSid, parent.DistinguishedName));
            }
        }

        if (parents.Count > MaxGroups || groups.Count > MaxGroups)
        {
            LogGroupsUnknown(_logger, user.DistinguishedName, MaxGroupDepth, MaxGroups);
            return null;
        }

        return groups;
    }

    /// <summary>
    /// OpenLDAP: the account's POSIX primary group, the posixGroup whose gidNumber is the account's own (it's a member though
    /// no memberUid names it), as a search term; empty when the account has no gidNumber, null when it can't be read (or
    /// isn't a number), which makes its groups unknown.
    /// </summary>
    private static async Task<string?> PosixPrimaryGroupTermsAsync(ILdapSession session, LdapEntry user, CancellationToken cancellationToken)
    {
        if (await ReadAsync(session, user.DistinguishedName, "(objectClass=*)", ["gidNumber", "objectClass"], cancellationToken) is not { } entry)
        {
            return null;
        }

        // A posixAccount always has a gidNumber; one that can't be read is unknown, not "no primary group". Without
        // objectClass there's no telling whether it's a posixAccount at all.
        var classes = entry.Texts("objectClass");
        var gids = entry.Texts("gidNumber");
        var posix = classes.Contains("posixAccount", StringComparer.OrdinalIgnoreCase);
        return classes.Length == 0 || (posix && gids.Length != 1) || gids.Length > 1 || gids.Any(gid => !IsPosixId(gid))
            ? null
            : string.Concat(gids.Select(gid => $"(&(objectClass=posixGroup)(gidNumber={gid.Trim()}))"));
    }

    private static bool IsPosixId(string value) =>
        value.Trim() is { Length: > 0 and <= 10 } trimmed && trimmed.All(char.IsAsciiDigit);

    /// <summary>The most uid values of one account that membership is looked up by; more makes its groups unknown.</summary>
    private const int MaxUidValues = 20;

    /// <summary>
    /// OpenLDAP: memberUid assertions for every uid value of <paramref name="user"/> (posixGroup's memberUid may name any of
    /// them); null when it has more than <see cref="MaxUidValues"/>.
    /// </summary>
    private static string? MemberUidTerms(LdapEntry user)
    {
        var uids = user.Texts("uid").Where(uid => uid.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return uids.Count > MaxUidValues ? null : string.Concat(uids.Select(uid => $"(memberUid={LdapFilter.Escape(uid)})"));
    }
    /// <summary>The SID of a group (OpenLDAP: its stand-in), or null when there's no such group.</summary>
    private async Task<string?> GroupSidAsync(ILdapSession session, string group, CancellationToken cancellationToken) =>
        await FindGroupAsync(session, group, _ad ? ["objectSid"] : ["entryUUID"], cancellationToken) is { } entry
            ? (_ad ? SidText.FromBytes(entry.FirstBytes("objectSid") ?? []) : SidText.StandInFor(ReadId(entry)))
            : null;

    /// <summary>Whether a user in <paramref name="groupSids"/> is a member of <paramref name="group"/>; false (logged by the caller) when the group isn't found.</summary>
    private async Task<bool?> IsMemberAsync(ILdapSession session, IReadOnlyList<(string Sid, string? Dn)>? groupSids, string group, CancellationToken cancellationToken)
    {
        if (await GroupSidAsync(session, group, cancellationToken) is not { } sid)
        {
            return null;
        }

        return groupSids?.Any(member => string.Equals(member.Sid, sid, StringComparison.OrdinalIgnoreCase)) == true;
    }

    /// <summary>
    /// Whether the user counts as protected beyond what the directory says (adminCount): a member of
    /// <see cref="DirectLdapPolicy.ProtectedGroups"/> or of the admin group. Fails closed: when a group can't be found or
    /// the user's groups can't be read, the user counts as protected.
    /// </summary>
    private async Task<bool> IsProtectedByPolicyAsync(ILdapSession session, IReadOnlyList<(string Sid, string? Dn)>? groups, CancellationToken cancellationToken)
    {
        var protectedGroups = _policy.CurrentValue.ProtectedGroups.Where(group => !string.IsNullOrWhiteSpace(group)).ToList();
        // Members of the admin group count as protected. While the Admin settings can't be used, nobody can be shown not to
        // be one, so everyone counts as protected (as when a protected group isn't found).
        if (_admin.CurrentOrNull() is not { } admin)
        {
            return true;
        }

        if (admin.Group is { Length: > 0 } adminGroup)
        {
            protectedGroups.Add(adminGroup);
        }

        if (protectedGroups.Count == 0)
        {
            return false;
        }

        if (groups is null)
        {
            return true;
        }

        foreach (var group in protectedGroups)
        {
            switch (await IsMemberAsync(session, groups, group, cancellationToken))
            {
                case null:
                    LogProtectedGroupMissing(_logger, group);
                    return true;
                case true:
                    return true;
            }
        }

        return false;
    }

    /// <summary>
    /// The suffixes a name@suffix login drops to find the login name (<see cref="LoginName.LookupKey"/>): the domain the
    /// base DN names, the registration suffix and, in Active Directory, the forest's alternate UPN suffixes.
    /// </summary>
    private async Task<string[]> UpnSuffixesAsync(ILdapSession session, CancellationToken cancellationToken)
    {
        var forest = _ad ? await ForestUpnSuffixesAsync(session, cancellationToken) : [];
        // The registration suffix only while registration is available, so a Registration section that's off, half set up
        // or refused never stops sign-in, password changes or recovery.
        return DirectorySuffixes.Known(_dnsDomain, _registration, forest);
    }

    /// <summary>
    /// The forest's alternate UPN suffixes (uPNSuffixes on CN=Partitions), kept for an hour. If they can't be read, none are
    /// used and the read is retried a few minutes later; the failure is logged once until a read works again.
    /// </summary>
    private async Task<string[]> ForestUpnSuffixesAsync(ILdapSession session, CancellationToken cancellationToken)
    {
        var now = _time.GetUtcNow();
        lock (_suffixGate)
        {
            if (now < _forestSuffixes.NextRead)
            {
                return _forestSuffixes.Suffixes;
            }
        }

        try
        {
            var root = await ReadAsync(session, string.Empty, "(objectClass=*)", ["configurationNamingContext"], cancellationToken);
            var configuration = root?.Text("configurationNamingContext") ?? throw new InvalidOperationException("The directory didn't report its configuration naming context.");
            var partitions = await ReadAsync(session, $"CN=Partitions,{configuration}", "(objectClass=*)", ["uPNSuffixes"], cancellationToken);
            var suffixes = partitions?.Texts("uPNSuffixes") ?? [];
            lock (_suffixGate)
            {
                _forestSuffixes = (suffixes, now + TimeSpan.FromHours(1));
                _suffixReadFailed = false;
            }

            return suffixes;
        }
        catch (Exception ex) when (ex is LdapResultException or InvalidOperationException)
        {
            bool first;
            string[] previous;
            lock (_suffixGate)
            {
                previous = _forestSuffixes.Suffixes;
                _forestSuffixes = (previous, now + TimeSpan.FromMinutes(5));
                first = !_suffixReadFailed;
                _suffixReadFailed = true;
            }

            if (first)
            {
                LogUpnSuffixesUnreadable(_logger, ex);
            }

            return previous;
        }
    }

    [LoggerMessage(EventId = 6118, Level = LogLevel.Warning, Message = "The forest's UPN suffixes couldn't be read, so names are matched with the domain and the registration suffix only until they can.")]
    private static partial void LogUpnSuffixesUnreadable(ILogger logger, Exception exception);

    /// <summary>userAccountControl, or null when it's missing or can't be read (the account then counts as disabled).</summary>
    private static int? UserAccountControl(LdapEntry entry) => AccountAttributeText.UserAccountControl(entry.Text("userAccountControl"));

    /// <summary>A filter value for binary data, every byte escaped.</summary>
    private static string Escape(byte[] bytes) => string.Concat(bytes.Select(b => $"\\{b:x2}"));

    /// <summary>A new password as unicodePwd takes it: in quotes, as UTF-16LE. Callers clear the bytes when they're done.</summary>
    private static byte[] UnicodePwd(string password) => System.Text.Encoding.Unicode.GetBytes($"\"{password}\"");

    /// <summary>Active Directory timestamps: 0 means "never/not set" and Int64.MaxValue means "doesn't expire".</summary>
    private static DateTimeOffset? FileTime(string? value)
    {
        if (!long.TryParse(value, CultureInfo.InvariantCulture, out var fileTime) || fileTime <= 0 || fileTime == long.MaxValue)
        {
            return null;
        }

        try
        {
            return new DateTimeOffset(DateTime.FromFileTimeUtc(fileTime));
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    /// <summary>LDAP generalized time (<c>20261218093000Z</c>, optionally with fractions), as AD's whenCreated and OpenLDAP's timestamps use.</summary>
    private static DateTimeOffset? GeneralizedTime(string? value)
    {
        string[] formats = ["yyyyMMddHHmmss'Z'", "yyyyMMddHHmmss.f'Z'", "yyyyMMddHHmmss.ff'Z'", "yyyyMMddHHmmss.fff'Z'", "yyyyMMddHHmmss.ffffff'Z'"];
        return DateTimeOffset.TryParseExact(value, formats, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time) ? time : null;
    }

    [LoggerMessage(EventId = 3213, Level = LogLevel.Warning, Message = "uniqueMember values couldn't all be read (more than {Max} of them, or the scan took over {Minutes} minutes), so every account's groups count as unknown until a later read succeeds: accounts count as protected, and group checks are refused.")]
    private static partial void LogUniqueMembersUnreadable(ILogger logger, int max, int minutes);

    [LoggerMessage(EventId = 3213, Level = LogLevel.Warning, Message = "The groups of {User} count as unknown: a uniqueMember value that could name {Member} can't be read (not a DN, or a malformed unique identifier). The account counts as protected, and group checks for it are refused.")]
    private static partial void LogUniqueMembersUnknown(ILogger logger, string user, string member);

    [LoggerMessage(EventId = 3214, Level = LogLevel.Warning, Message = "The groups of {User} count as unknown: {Reason}. The account counts as protected, and group checks for it are refused.")]
    private static partial void LogGroupsUnreadable(ILogger logger, string user, string reason);

    [LoggerMessage(EventId = 3212, Level = LogLevel.Warning, Message = "The groups of {User} go deeper than {Depth} levels or number more than {Count}, so they count as unknown: the account counts as protected, and group checks for it are refused.")]
    private static partial void LogGroupsUnknown(ILogger logger, string user, int depth, int count);

    [LoggerMessage(EventId = 3206, Level = LogLevel.Warning, Message = "The protected group '{Group}' wasn't found, so every account counts as protected until it is (DirectLdap:ProtectedGroups or Admin:Group).")]
    private static partial void LogProtectedGroupMissing(ILogger logger, string group);
}
