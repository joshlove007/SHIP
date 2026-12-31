using System.Globalization;
using System.Text;
using Ship.Core.Directory;
using Ship.Ldap;
using Ship.Ldap.Client;
using Ship.Ldap.Directory;
using Ship.Ldap.Filters;

namespace Ship.Tests.Ldap;

/// <summary>
/// An LDAP server in memory, behind the same <see cref="ILdapConnector"/> the real client implements: entries, binds,
/// filters (including Active Directory's bitwise and in-chain rules), modifies with Active Directory's unicodePwd rules,
/// and OpenLDAP's Password Modify and ppolicy attributes. Just enough of each to test the directory code.
/// </summary>
internal sealed class FakeLdapServer : ILdapConnector
{
    public const string ServicePassword = "Service-Account-Pa55";
    public const string BaseDn = "DC=example,DC=test";
    public const string DomainSid = "S-1-5-21-1000-2000-3000";

    private static readonly HashSet<string> DnAttributes = new(StringComparer.OrdinalIgnoreCase) { "member", "memberOf", "manager", "uniqueMember", "entryDN" };

    private readonly Dictionary<string, FakeEntry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _gate = new();

    /// <param name="serviceDn">The service account's DN as the server writes it (and returns it in results).</param>
    public FakeLdapServer(DirectoryFlavor flavor, string? serviceDn = null)
    {
        Flavor = flavor;
        ServiceDn = serviceDn ?? (IsAd ? $"CN=svc-ship,OU=Service,{BaseDn}" : $"uid=svc-ship,ou=service,{BaseDn}");
        Add(BaseDn, ("objectClass", ["top", "domain", "domainDNS"]), ("minPwdLength", ["8"]), ("pwdProperties", ["1"]), ("pwdHistoryLength", ["24"]),
            ("minPwdAge", ["-864000000000"]), ("maxPwdAge", ["-36288000000000"]));
        if (IsAd)
        {
            // Every account's primary group unless a test says otherwise, as in a real domain.
            AddGroup("Domain Users", $"CN=Domain Users,CN=Users,{BaseDn}", 513);
        }

        AddUser("svc-ship", "Service Account", ServiceDn, ServicePassword, rid: 1100);
    }

    public DirectoryFlavor Flavor { get; }

    /// <summary>Each entry's nTSecurityDescriptor, by DN; an Active Directory user without one set here lets itself change its password.</summary>
    public Dictionary<string, byte[]> Dacls { get; } = new(StringComparer.OrdinalIgnoreCase);

    public bool IsAd => Flavor != DirectoryFlavor.OpenLdap;

    public string ServiceDn { get; }

    public LdapConnectionSettings Settings => new()
    {
        Flavor = Flavor,
        Server = "dc1.example.test",
        BaseDn = BaseDn,
        BindDn = BindDnAsTyped ?? ServiceDn,
        PasswordPolicyDn = PasswordPolicyDn,
    };

    /// <summary>The default ppolicy entry named in SHIP's settings (OpenLDAP), if any.</summary>
    public string? PasswordPolicyDn { get; set; }

    /// <summary>
    /// OpenLDAP's ppolicy answer to a user's bind, by DN: sent back with a successful bind, or with
    /// <see cref="PasswordPolicyResponse.PasswordExpired"/> the bind is refused (no grace logins left).
    /// </summary>
    public Dictionary<string, PasswordPolicyResponse> BindPolicies { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The service account's DN as written in SHIP's settings, when it's written differently from <see cref="ServiceDn"/>.</summary>
    public string? BindDnAsTyped { get; set; }

    /// <summary>Whether the service account may read tokenGroups (Active Directory: the Windows Authorization Access Group).</summary>
    public bool TokenGroupsReadable { get; set; } = true;

    /// <summary>Entries the service account may not modify (insufficientAccessRights).</summary>
    public HashSet<string> ReadOnly { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Every successful change, as "kind dn attribute", in order. Values are never recorded.</summary>
    public List<string> Changes { get; } = [];

    /// <summary>Awaited before each search with its filter, so a test can hold searches back (or make one fail).</summary>
    public Func<string, Task>? BeforeSearch { get; set; }

    /// <summary>Every search's filter, in order.</summary>
    public System.Collections.Concurrent.ConcurrentQueue<string> Searches { get; } = new();

    /// <summary>Who has bound with which DN, in order.</summary>
    public List<string> BoundAs { get; } = [];

    public FakeEntry this[string dn] => _entries[LdapDn.Normalize(dn)];

    public bool Exists(string dn) => _entries.ContainsKey(LdapDn.Normalize(dn));

    public FakeEntry Add(string dn, params (string Name, string[] Values)[] attributes)
    {
        var entry = new FakeEntry(dn);
        foreach (var (name, values) in attributes)
        {
            entry.Set(name, values);
        }

        if (IsAd)
        {
            entry.SetBytes("objectGUID", Guid.NewGuid().ToByteArray());
        }
        else
        {
            entry.Set("entryUUID", Guid.NewGuid().ToString("D"));
        }

        lock (_gate)
        {
            _entries[LdapDn.Normalize(dn)] = entry;
        }

        return entry;
    }

    /// <summary>A person: an AD user (sAMAccountName, objectSid ending in <paramref name="rid"/>) or an inetOrgPerson (uid).</summary>
    public FakeEntry AddUser(string login, string displayName, string dn, string? password, int rid, string? mail = null, bool disabled = false)
    {
        var entry = IsAd
            ? Add(dn,
                ("objectClass", ["top", "person", "organizationalPerson", "user"]),
                ("objectCategory", ["person"]),
                ("sAMAccountName", [login]),
                ("userPrincipalName", [$"{login}@example.test"]),
                ("displayName", [displayName]),
                ("userAccountControl", [(0x200 | (disabled ? 2 : 0)).ToString(CultureInfo.InvariantCulture)]),
                ("pwdLastSet", ["133000000000000000"]))
            : Add(dn,
                ("objectClass", ["top", "person", "organizationalPerson", "inetOrgPerson"]),
                ("uid", [login]),
                ("cn", [displayName]),
                ("sn", [displayName.Split(' ')[^1]]),
                ("displayName", [displayName]));
        if (IsAd)
        {
            entry.SetBytes("objectSid", SidText.ToBytes($"{DomainSid}-{rid}")!);
            entry.Set("primaryGroupID", "513");
        }
        else if (disabled)
        {
            entry.Set("pwdAccountLockedTime", OpenLdapFilter.PermanentLock);
        }

        if (mail is not null)
        {
            entry.Set("mail", mail);
        }

        entry.Password = password;
        return entry;
    }

    public FakeEntry AddGroup(string name, string dn, int rid, params string[] memberDns)
    {
        var entry = IsAd
            ? Add(dn, ("objectClass", ["top", "group"]), ("objectCategory", ["group"]), ("sAMAccountName", [name]), ("cn", [name]), ("name", [name]))
            : Add(dn, ("objectClass", ["top", "groupOfNames"]), ("cn", [name]));
        if (IsAd)
        {
            entry.SetBytes("objectSid", SidText.ToBytes($"{DomainSid}-{rid}")!);
        }

        if (memberDns.Length > 0)
        {
            entry.Set("member", memberDns);
        }

        return entry;
    }

    public string SidOf(string dn) => IsAd
        ? SidText.FromBytes(this[dn].Bytes("objectSid")[0])!
        : SidText.StandInFor(Guid.Parse(this[dn].Text("entryUUID")!));

    public Guid IdOf(string dn) => IsAd ? new Guid(this[dn].Bytes("objectGUID")[0]) : Guid.Parse(this[dn].Text("entryUUID")!);

    public Task<ILdapSession> OpenAsync(CancellationToken cancellationToken) =>
        Task.FromResult<ILdapSession>(Bind(ServiceDn, ServicePassword));

    public Task<ILdapSession> OpenAsUserAsync(string distinguishedName, string password, CancellationToken cancellationToken) =>
        Task.FromResult<ILdapSession>(Bind(distinguishedName, password));

    private Session Bind(string dn, string password)
    {
        lock (_gate)
        {
            BoundAs.Add(dn);
            if (string.IsNullOrEmpty(password) || !_entries.TryGetValue(LdapDn.Normalize(dn), out var entry) || entry.Password != password)
            {
                throw new LdapResultException(LdapResultCodes.InvalidCredentials, "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v4563");
            }

            if (IsAd && entry.Text("pwdLastSet") == "0")
            {
                throw new LdapResultException(LdapResultCodes.InvalidCredentials, "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 773, v4563");
            }

            if (IsAd && (int.Parse(entry.Text("userAccountControl") ?? "512", CultureInfo.InvariantCulture) & 2) != 0)
            {
                throw new LdapResultException(LdapResultCodes.InvalidCredentials, "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 533, v4563");
            }

            if (!IsAd && entry.Text("pwdAccountLockedTime") is not null)
            {
                throw new LdapResultException(LdapResultCodes.InvalidCredentials, string.Empty);
            }

            var policy = LdapDn.AreEqual(dn, ServiceDn) ? null : BindPolicies.FirstOrDefault(pair => LdapDn.AreEqual(pair.Key, dn)).Value;
            if (policy is { Error: PasswordPolicyResponse.PasswordExpired })
            {
                throw new LdapResultException(LdapResultCodes.InvalidCredentials, string.Empty) { BindPolicy = policy };
            }

            return new Session(this, dn) { BindPolicy = policy };
        }
    }

    private int _nextRid = 2000;

    private void Complete(FakeEntry entry, string rdn)
    {
        var name = rdn[(rdn.IndexOf('=', StringComparison.Ordinal) + 1)..];
        entry.Set("name", name);
        entry.Set(rdn[..rdn.IndexOf('=', StringComparison.Ordinal)].ToLowerInvariant(), name);
        var kind = entry.Text("objectClass") ?? string.Empty;
        string[] chain = kind switch
        {
            "user" => ["top", "person", "organizationalPerson", "user"],
            _ => ["top", kind],
        };
        entry.Set("objectClass", chain);
        entry.Set("objectCategory", kind == "user" ? "person" : kind);
        if (kind is "user" or "group")
        {
            entry.SetBytes("objectSid", SidText.ToBytes($"{DomainSid}-{_nextRid++}")!);
        }

        if (kind == "user")
        {
            entry.Set("primaryGroupID", "513");
            entry.Set("pwdLastSet", "0");
        }
    }

    /// <summary>A self-relative descriptor whose only entry lets Everyone change the password.</summary>
    private static byte[] AllowsPasswordChange()
    {
        byte[] everyone = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        var ace = new byte[8 + everyone.Length];
        ace[2] = (byte)ace.Length;
        ace[5] = 0x01; // ADS_RIGHT_DS_CONTROL_ACCESS (0x100): every extended right, no object type.
        everyone.CopyTo(ace, 8);
        byte[] acl = [4, 0, (byte)(8 + ace.Length), 0, 1, 0, 0, 0, .. ace];
        byte[] header = [1, 0, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0];
        return [.. header, .. acl];
    }

    /// <summary>The domain's (or ppolicy's) rule in this fake: at least 8 characters.</summary>
    private void CheckPassword(string password)
    {
        if (password.Length < 8)
        {
            throw IsAd
                ? new LdapResultException(LdapResultCodes.UnwillingToPerform, "0000052D: SvcErr: DSID-031A1254, problem 5003 (WILL_NOT_PERFORM), data 0")
                : new LdapResultException(LdapResultCodes.ConstraintViolation, "Password fails quality checking policy");
        }
    }

    private FakeEntry Find(string dn) =>
        _entries.TryGetValue(LdapDn.Normalize(dn), out var entry) ? entry : throw new LdapResultException(LdapResultCodes.NoSuchObject, "0000208D: NameErr: no such object");

    private void CheckDefined(string attribute)
    {
        string[] adOnly = ["otherMailbox", "userAccountControl", "unicodePwd", "adminDescription", "sAMAccountName", "lockoutTime", "pwdLastSet"];
        if (!IsAd && adOnly.Contains(attribute, StringComparer.OrdinalIgnoreCase))
        {
            throw new LdapResultException(LdapResultCodes.UndefinedAttributeType, $"{attribute}: attribute type undefined");
        }
    }

    private void Apply(FakeEntry entry, LdapModification modification)
    {
        CheckDefined(modification.Attribute);
        var name = modification.Attribute;
        if (IsAd && string.Equals(name, "unicodePwd", StringComparison.OrdinalIgnoreCase))
        {
            ApplyUnicodePwd(entry, modification);
            return;
        }

        var values = modification.Values.ToList();
        switch (modification.Kind)
        {
            case LdapModificationKind.Replace when values.Count == 0:
                entry.Remove(name);
                break;
            case LdapModificationKind.Replace:
                entry.SetBytes(name, [.. values]);
                break;
            case LdapModificationKind.Add:
                if (entry.Bytes(name).Any(existing => values.Any(value => existing.AsSpan().SequenceEqual(value))))
                {
                    throw new LdapResultException(LdapResultCodes.AttributeOrValueExists, "value exists");
                }

                entry.SetBytes(name, [.. entry.Bytes(name), .. values]);
                break;
            case LdapModificationKind.Delete when values.Count == 0:
                if (!entry.Has(name))
                {
                    throw new LdapResultException(LdapResultCodes.NoSuchAttribute, "no such attribute");
                }

                entry.Remove(name);
                break;
            case LdapModificationKind.Delete:
                var remaining = entry.Bytes(name).Where(existing => !values.Any(value => existing.AsSpan().SequenceEqual(value))).ToList();
                if (remaining.Count != entry.Bytes(name).Count - values.Count)
                {
                    throw new LdapResultException(LdapResultCodes.NoSuchAttribute, "00002120: AtrErr: no such value");
                }

                if (remaining.Count == 0)
                {
                    entry.Remove(name);
                }
                else
                {
                    entry.SetBytes(name, [.. remaining]);
                }

                break;
        }
    }

    /// <summary>Active Directory: replace is a reset; delete (the old value) then add (the new one) is a change that checks the old one.</summary>
    private void ApplyUnicodePwd(FakeEntry entry, LdapModification modification)
    {
        var value = Encoding.Unicode.GetString(modification.Values[0]);
        if (!value.StartsWith('"') || !value.EndsWith('"'))
        {
            throw new LdapResultException(LdapResultCodes.UnwillingToPerform, "0000001F: SvcErr: DSID-031A12D2, problem 5003 (WILL_NOT_PERFORM)");
        }

        value = value[1..^1];
        switch (modification.Kind)
        {
            case LdapModificationKind.Replace:
                CheckPassword(value);
                entry.Password = value;
                break;
            case LdapModificationKind.Delete when entry.Password != value:
                throw new LdapResultException(LdapResultCodes.ConstraintViolation, "00000056: AtrErr: DSID-03190F80, #1: 0: 00000056: DSID-03190F80, problem 1005 (CONSTRAINT_ATT_TYPE), data 0, Att 9005a (unicodePwd)");
            case LdapModificationKind.Delete:
                entry.PasswordChecked = true;
                break;
            case LdapModificationKind.Add when entry.PasswordChecked:
                CheckPassword(value);
                entry.Password = value;
                break;
            default:
                throw new LdapResultException(LdapResultCodes.UnwillingToPerform, "0000001F: SvcErr: DSID-031A12D2, problem 5003 (WILL_NOT_PERFORM)");
        }
    }

    private LdapEntry Project(FakeEntry entry, IReadOnlyList<string> attributes)
    {
        var values = new Dictionary<string, IReadOnlyList<byte[]>>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in attributes)
        {
            if (Computed(entry, name) is { Count: > 0 } found)
            {
                values[name] = found;
            }
        }

        return new LdapEntry(entry.Dn, values);
    }

    /// <summary>Stored values, plus what the server computes: tokenGroups in Active Directory, and memberOf (OpenLDAP's overlay).</summary>
    private IReadOnlyList<byte[]> Computed(FakeEntry entry, string name)
    {
        if (string.Equals(name, "tokenGroups", StringComparison.OrdinalIgnoreCase))
        {
            // Like Active Directory: the groups the account is in, its primary group and every group that one is in.
            if (!IsAd || !TokenGroupsReadable)
            {
                return [];
            }

            var groups = GroupsOf(entry.Dn);
            if (entry.Text("primaryGroupID") is { } primary &&
                _entries.Values.FirstOrDefault(group => group.Bytes("objectSid") is [var sid, ..] && SidText.FromBytes(sid) == $"{DomainSid}-{primary}") is { } primaryGroup)
            {
                groups.AddRange(new[] { primaryGroup }.Concat(GroupsOf(primaryGroup.Dn)).Where(group => !groups.Contains(group)));
            }

            return [.. groups.Distinct().Select(group => group.Bytes("objectSid")[0])];
        }

        if (string.Equals(name, "entryDN", StringComparison.OrdinalIgnoreCase) || (IsAd && string.Equals(name, "distinguishedName", StringComparison.OrdinalIgnoreCase)))
        {
            return [Encoding.UTF8.GetBytes(entry.Dn)];
        }

        if (string.Equals(name, "memberOf", StringComparison.OrdinalIgnoreCase))
        {
            return [.. _entries.Values.Where(group => group.Texts("member").Any(member => LdapDn.AreEqual(member, entry.Dn))).Select(group => Encoding.UTF8.GetBytes(group.Dn))];
        }

        return entry.Bytes(name);
    }

    /// <summary>Every group <paramref name="dn"/> is in, nested ones included.</summary>
    private List<FakeEntry> GroupsOf(string dn)
    {
        var found = new List<FakeEntry>();
        var queue = new Queue<string>([dn]);
        while (queue.Count > 0)
        {
            var member = queue.Dequeue();
            foreach (var group in _entries.Values.Where(group => group.Texts("member").Any(value => LdapDn.AreEqual(value, member))))
            {
                if (!found.Contains(group))
                {
                    found.Add(group);
                    queue.Enqueue(group.Dn);
                }
            }
        }

        return found;
    }

    private bool Matches(FakeEntry entry, LdapFilterNode filter) => filter switch
    {
        AndFilter and => and.Children.All(child => Matches(entry, child)),
        OrFilter or => or.Children.Any(child => Matches(entry, child)),
        NotFilter not => !Matches(entry, not.Child),
        PresentFilter present => Computed(entry, present.Attribute).Count > 0,
        CompareFilter { Operator: FilterOperator.GreaterOrEqual } atLeast =>
            Computed(entry, atLeast.Attribute).Any(value => AtLeast(Encoding.UTF8.GetString(value), Encoding.UTF8.GetString(atLeast.Value))),
        CompareFilter compare => Computed(entry, compare.Attribute).Any(value => Equal(compare.Attribute, value, compare.Value)),
        SubstringFilter substring => Computed(entry, substring.Attribute).Any(value => MatchesSubstring(Encoding.UTF8.GetString(value), substring)),
        ExtensibleFilter { MatchingRule: OpenLdapFilter.BitAndRule } bits when IsAd =>
            int.TryParse(entry.Text(bits.Attribute!), CultureInfo.InvariantCulture, out var flags) &&
            (flags & int.Parse(bits.Text, CultureInfo.InvariantCulture)) == int.Parse(bits.Text, CultureInfo.InvariantCulture),
        ExtensibleFilter { MatchingRule: OpenLdapFilter.InChainRule } chain when IsAd =>
            string.Equals(chain.Attribute, "memberOf", StringComparison.OrdinalIgnoreCase)
                ? GroupsOf(entry.Dn).Any(group => LdapDn.AreEqual(group.Dn, chain.Text))
                : GroupsOf(chain.Text).Any(group => LdapDn.AreEqual(group.Dn, entry.Dn)),
        _ => throw new LdapResultException(LdapResultCodes.ProtocolError, $"The fake server doesn't understand {filter}."),
    };

    // Numbers (lockoutTime) by value; times in LDAP's generalized form sort as text.
    private static bool AtLeast(string stored, string asserted) =>
        long.TryParse(stored, CultureInfo.InvariantCulture, out var left) && long.TryParse(asserted, CultureInfo.InvariantCulture, out var right)
            ? left >= right
            : string.CompareOrdinal(stored, asserted) >= 0;

    private static bool Equal(string attribute, byte[] stored, byte[] asserted)
    {
        if (attribute is "objectSid" or "objectGUID")
        {
            return stored.AsSpan().SequenceEqual(asserted);
        }

        var left = Encoding.UTF8.GetString(stored);
        var right = Encoding.UTF8.GetString(asserted);
        return DnAttributes.Contains(attribute) ? LdapDn.AreEqual(left, right) : string.Equals(left, right, StringComparison.OrdinalIgnoreCase);
    }

    private static bool MatchesSubstring(string value, SubstringFilter filter)
    {
        var position = 0;
        if (filter.Initial is { } initial)
        {
            var text = Encoding.UTF8.GetString(initial);
            if (!value.StartsWith(text, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            position = text.Length;
        }

        foreach (var part in filter.Any.Select(Encoding.UTF8.GetString))
        {
            var index = value.IndexOf(part, position, StringComparison.OrdinalIgnoreCase);
            if (index < 0)
            {
                return false;
            }

            position = index + part.Length;
        }

        return filter.Final is not { } final || value[position..].EndsWith(Encoding.UTF8.GetString(final), StringComparison.OrdinalIgnoreCase);
    }

    private sealed class Session(FakeLdapServer server, string boundAs) : ILdapSession
    {
        public PasswordPolicyResponse? BindPolicy { get; init; }

        public async Task<IReadOnlyList<LdapEntry>> SearchAsync(
            string baseDn, LdapScope scope, string filter, IReadOnlyList<string> attributes, int sizeLimit, CancellationToken cancellationToken)
        {
            server.Searches.Enqueue(filter);
            if (server.BeforeSearch is { } hook)
            {
                await hook(filter);
            }

            return Search(baseDn, scope, filter, attributes, sizeLimit);
        }

        /// <summary>As Active Directory with the extended DN control: member, memberOf and managedBy values as &lt;GUID=...&gt;;&lt;SID=...&gt;;DN.</summary>
        public async Task<IReadOnlyList<LdapEntry>> SearchExtendedAsync(
            string baseDn, LdapScope scope, string filter, IReadOnlyList<string> attributes, int sizeLimit, CancellationToken cancellationToken)
        {
            var found = await SearchAsync(baseDn, scope, filter, attributes, sizeLimit, cancellationToken);
            if (!server.IsAd)
            {
                return found;
            }

            lock (server._gate)
            {
                // The entry's own DN comes back extended too.
                return [.. found.Select(entry => new LdapEntry(Encoding.UTF8.GetString(Extended(entry.DistinguishedName)), entry.AttributeNames.ToDictionary(
                    name => name,
                    name => (IReadOnlyList<byte[]>)(DnAttributes.Contains(name) ? [.. entry.Bytes(name).Select(value => Extended(Encoding.UTF8.GetString(value)))] : entry.Bytes(name)),
                    StringComparer.OrdinalIgnoreCase)))];
            }
        }

        public Task<byte[]?> ReadDaclAsync(string distinguishedName, CancellationToken cancellationToken)
        {
            lock (server._gate)
            {
                _ = server.Find(distinguishedName);
                return Task.FromResult<byte[]?>(server.Dacls.GetValueOrDefault(LdapDn.Normalize(distinguishedName)) ?? (server.IsAd ? AllowsPasswordChange() : null));
            }
        }

        private byte[] Extended(string dn)
        {
            if (!server._entries.TryGetValue(LdapDn.Normalize(dn), out var target) || target.Bytes("objectGUID") is not [var guid, ..])
            {
                return Encoding.UTF8.GetBytes(dn);
            }

            var sid = target.Bytes("objectSid") is [var sidBytes, ..] ? $"<SID={SidText.FromBytes(sidBytes)}>;" : string.Empty;
            return Encoding.UTF8.GetBytes($"<GUID={new Guid(guid):D}>;{sid}{dn}");
        }

        private IReadOnlyList<LdapEntry> Search(string baseDn, LdapScope scope, string filter, IReadOnlyList<string> attributes, int sizeLimit)
        {
            var parsed = LdapFilterParser.Parse(filter);
            lock (server._gate)
            {
                if (baseDn.Length == 0)
                {
                    return [new LdapEntry(string.Empty, new Dictionary<string, IReadOnlyList<byte[]>>
                    {
                        ["configurationNamingContext"] = [Encoding.UTF8.GetBytes($"CN=Configuration,{BaseDn}")],
                        ["schemaNamingContext"] = [Encoding.UTF8.GetBytes($"CN=Schema,CN=Configuration,{BaseDn}")],
                        ["subschemaSubentry"] = [Encoding.UTF8.GetBytes("cn=Subschema")],
                    })];
                }

                _ = server.Find(baseDn);
                IReadOnlyList<LdapEntry> found = [.. server._entries.Values
                    .Where(entry => scope switch
                    {
                        LdapScope.Base => LdapDn.AreEqual(entry.Dn, baseDn),
                        LdapScope.OneLevel => LdapDn.AreEqual(string.Join(',', LdapDn.Split(entry.Dn).Skip(1)), baseDn),
                        _ => LdapDn.IsWithin(entry.Dn, baseDn),
                    })
                    .Where(entry => server.Matches(entry, parsed))
                    .Take(sizeLimit > 0 ? sizeLimit : int.MaxValue)
                    .Select(entry => server.Project(entry, attributes))];
                return found;
            }
        }

        public Task ModifyAsync(string distinguishedName, IReadOnlyList<LdapModification> modifications, LdapControl? control, CancellationToken cancellationToken)
        {
            lock (server._gate)
            {
                var entry = server.Find(distinguishedName);
                if (server.ReadOnly.Contains(LdapDn.Normalize(distinguishedName)))
                {
                    throw new LdapResultException(LdapResultCodes.InsufficientAccessRights, "00000005: SecErr: DSID-03152870, problem 4003 (INSUFF_ACCESS_RIGHTS)");
                }

                // All or nothing, as LDAP modifies are.
                var copy = entry.Clone();
                foreach (var modification in modifications)
                {
                    server.Apply(copy, modification);
                }

                entry.CopyFrom(copy);
                server.Changes.AddRange(modifications.Select(modification => $"{modification.Kind} {distinguishedName} {modification.Attribute}"));
                return Task.CompletedTask;
            }
        }

        public Task AddAsync(string distinguishedName, IReadOnlyList<LdapModification> attributes, CancellationToken cancellationToken)
        {
            lock (server._gate)
            {
                if (server._entries.ContainsKey(LdapDn.Normalize(distinguishedName)))
                {
                    throw new LdapResultException(LdapResultCodes.EntryAlreadyExists, "00000524: UpdErr: DSID-031A11E2, problem 6005 (ENTRY_EXISTS)");
                }

                var entry = new FakeEntry(distinguishedName);
                foreach (var attribute in attributes)
                {
                    server.CheckDefined(attribute.Attribute);
                    entry.SetBytes(attribute.Attribute, [.. attribute.Values]);
                }

                if (server.IsAd)
                {
                    // As in Active Directory and Samba, the parent must be there, and the server fills in what follows from the class and name.
                    var parts = LdapDn.Split(distinguishedName);
                    _ = server.Find(string.Join(',', parts.Skip(1)));
                    server.Complete(entry, parts[0]);
                    entry.SetBytes("objectGUID", Guid.NewGuid().ToByteArray());
                }
                else
                {
                    entry.Set("entryUUID", Guid.NewGuid().ToString("D"));
                }

                server._entries[LdapDn.Normalize(distinguishedName)] = entry;
                server.Changes.Add($"Add {distinguishedName}");
                return Task.CompletedTask;
            }
        }

        public Task DeleteAsync(string distinguishedName, CancellationToken cancellationToken)
        {
            lock (server._gate)
            {
                _ = server.Find(distinguishedName);
                server._entries.Remove(LdapDn.Normalize(distinguishedName));
                server.Changes.Add($"Delete {distinguishedName}");
                return Task.CompletedTask;
            }
        }

        public Task PasswordModifyAsync(string userDn, string? oldPassword, string newPassword, CancellationToken cancellationToken)
        {
            lock (server._gate)
            {
                if (server.IsAd)
                {
                    throw new LdapResultException(LdapResultCodes.ProtocolError, "Unsupported extended operation");
                }

                var entry = server.Find(userDn);
                var own = LdapDn.AreEqual(boundAs, userDn);
                if (!own && !LdapDn.AreEqual(boundAs, server.ServiceDn))
                {
                    throw new LdapResultException(LdapResultCodes.InsufficientAccessRights, "no write access to userPassword");
                }

                if (oldPassword is not null && entry.Password != oldPassword)
                {
                    throw new LdapResultException(LdapResultCodes.UnwillingToPerform, "unwilling to verify old password");
                }

                server.CheckPassword(newPassword);
                entry.Password = newPassword;
                entry.Remove("pwdReset");
                entry.Set("pwdChangedTime", "20261217120000Z");
                server.Changes.Add($"PasswordModify {userDn} {(own ? "self" : "service")}");
                return Task.CompletedTask;
            }
        }

        public void Dispose()
        {
        }
    }

    /// <summary>One entry. Its password is kept apart from the attributes, like a real server's.</summary>
    internal sealed class FakeEntry(string dn)
    {
        private readonly Dictionary<string, List<byte[]>> _attributes = new(StringComparer.OrdinalIgnoreCase);

        public string Dn { get; } = dn;

        public string? Password { get; set; }

        public bool PasswordChecked { get; set; }

        public bool Has(string name) => _attributes.TryGetValue(name, out var values) && values.Count > 0;

        public IReadOnlyList<byte[]> Bytes(string name) => _attributes.TryGetValue(name, out var values) ? values : [];

        public string[] Texts(string name) => [.. Bytes(name).Select(Encoding.UTF8.GetString)];

        public string? Text(string name) => Texts(name).FirstOrDefault();

        public void Set(string name, params string[] values) => _attributes[name] = [.. values.Select(Encoding.UTF8.GetBytes)];

        public void SetBytes(string name, params byte[][] values) => _attributes[name] = [.. values];

        public void Remove(string name) => _attributes.Remove(name);

        public FakeEntry Clone()
        {
            var copy = new FakeEntry(Dn) { Password = Password };
            foreach (var (name, values) in _attributes)
            {
                copy._attributes[name] = [.. values];
            }

            return copy;
        }

        public void CopyFrom(FakeEntry other)
        {
            _attributes.Clear();
            foreach (var (name, values) in other._attributes)
            {
                _attributes[name] = [.. values];
            }

            Password = other.Password;
            PasswordChecked = false;
        }
    }
}
