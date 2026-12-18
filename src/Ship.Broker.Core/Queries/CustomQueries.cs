using System.Globalization;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// Queries built in the console: allow-listed attributes, operators that fit each attribute's type, and values checked and
/// escaped here before they become an LDAP filter. Groups are named by objectGUID and looked up as the admin, so no DN from
/// the portal reaches a filter.
/// </summary>
internal sealed class CustomQueries(AdminObjects objects)
{
    private const int MaxDays = 36500;
    private const int MaxColumns = 4;

    private static readonly AdminQueryObjectKind[] AllKinds = [AdminQueryObjectKind.Users, AdminQueryObjectKind.Computers, AdminQueryObjectKind.Groups, AdminQueryObjectKind.Contacts];
    private static readonly AdminQueryObjectKind[] People = [AdminQueryObjectKind.Users, AdminQueryObjectKind.Contacts];
    private static readonly AdminQueryObjectKind[] Accounts = [AdminQueryObjectKind.Users, AdminQueryObjectKind.Computers];
    private static readonly AdminQueryObjectKind[] Principals = [AdminQueryObjectKind.Users, AdminQueryObjectKind.Computers, AdminQueryObjectKind.Groups];

    private static readonly AdminQueryOperator[] TextOperators =
        [AdminQueryOperator.Is, AdminQueryOperator.IsNot, AdminQueryOperator.Contains, AdminQueryOperator.StartsWith, AdminQueryOperator.EndsWith, AdminQueryOperator.Present, AdminQueryOperator.NotPresent];

    private static readonly AdminQueryOperator[] NumberOperators =
        [AdminQueryOperator.Is, AdminQueryOperator.IsNot, AdminQueryOperator.AtLeast, AdminQueryOperator.AtMost, AdminQueryOperator.Present, AdminQueryOperator.NotPresent];

    private static readonly AdminQueryOperator[] DaysOperators =
        [AdminQueryOperator.OlderThanDays, AdminQueryOperator.NewerThanDays, AdminQueryOperator.Present, AdminQueryOperator.NotPresent];

    private static readonly AdminQueryOperator[] FlagOperators = [AdminQueryOperator.FlagSet, AdminQueryOperator.FlagNotSet];

    private static readonly AdminQueryOperator[] GroupOperators = [AdminQueryOperator.MemberOf, AdminQueryOperator.NotMemberOf, AdminQueryOperator.MemberOfNested];

    private static readonly AdminQueryOperator[] LinkOperators = [AdminQueryOperator.Present, AdminQueryOperator.NotPresent];

    /// <summary>Every attribute the builder offers (before the broker policy hides any).</summary>
    public static IReadOnlyList<QueryAttribute> Attributes { get; } =
    [
        Text("name", "Name", AllKinds),
        Text("displayName", "Display name", AllKinds),
        Text("sAMAccountName", "Username", Principals),
        Text("userPrincipalName", "Sign-in name", [AdminQueryObjectKind.Users]),
        Text("givenName", "First name", People),
        Text("sn", "Last name", People),
        Text("mail", "Email", [AdminQueryObjectKind.Users, AdminQueryObjectKind.Groups, AdminQueryObjectKind.Contacts]),
        Text("description", "Description", AllKinds),
        Text("title", "Job title", People),
        Text("department", "Department", People),
        Text("company", "Company", People),
        Text("physicalDeliveryOfficeName", "Office", People),
        Text("l", "City", People),
        Text("employeeID", "Employee ID", [AdminQueryObjectKind.Users]),
        Text("telephoneNumber", "Phone", People),
        Text("info", "Notes", AllKinds),
        Text("dNSHostName", "DNS name", [AdminQueryObjectKind.Computers]),
        Text("operatingSystem", "Operating system", [AdminQueryObjectKind.Computers]),
        Text("operatingSystemVersion", "Operating system version", [AdminQueryObjectKind.Computers]),
        Text("location", "Location", [AdminQueryObjectKind.Computers]),
        Text("servicePrincipalName", "Service principal name", Accounts),
        new(new AdminQueryField("adminCount", "adminCount (protected)", AdminQueryValueType.Number, NumberOperators, Principals), "adminCount"),
        Days("lastLogonTimestamp", "Last sign-in (approximate)", Accounts, fileTime: true),
        Days("pwdLastSet", "Password last set", Accounts, fileTime: true),
        Days("lockoutTime", "Locked out", [AdminQueryObjectKind.Users], fileTime: true),
        Days("whenCreated", "Created", AllKinds, fileTime: false),
        Days("whenChanged", "Changed", AllKinds, fileTime: false),
        Flags("accountFlags", "userAccountControl", "Account flags", Accounts,
        [
            ("Disabled", "Disabled", 0x2),
            ("PasswordNeverExpires", "Password never expires", 0x10000),
            ("PasswordNotRequired", "Password not required", 0x20),
            ("SmartcardRequired", "Smart card required", 0x40000),
            ("NoPreauthentication", "Kerberos pre-authentication not required", 0x400000),
            ("TrustedForDelegation", "Trusted for unconstrained delegation", 0x80000),
            ("TrustedToAuthenticateForDelegation", "Trusted to authenticate for delegation", 0x1000000),
            ("NotDelegated", "Sensitive and can't be delegated", 0x100000),
            ("ReversibleEncryption", "Password stored with reversible encryption", 0x80),
        ]),
        Flags("groupType", "groupType", "Group type", [AdminQueryObjectKind.Groups],
        [
            ("Security", "Security group", 0x80000000),
            ("Global", "Global scope", 0x2),
            ("DomainLocal", "Domain local scope", 0x4),
            ("Universal", "Universal scope", 0x8),
        ]),
        new(new AdminQueryField("memberOf", "Member of", AdminQueryValueType.Group, GroupOperators, AllKinds), "memberOf"),
        new(new AdminQueryField("manager", "Manager", AdminQueryValueType.Link, LinkOperators, People), "manager"),
        new(new AdminQueryField("managedBy", "Managed by", AdminQueryValueType.Link, LinkOperators, [AdminQueryObjectKind.Groups, AdminQueryObjectKind.Computers]), "managedBy"),
    ];

    /// <summary>The attributes the builder offers now: the ones the broker policy hides are left out.</summary>
    public IReadOnlyList<AdminQueryField> Offered()
    {
        var neverRead = objects.Rules.NeverRead;
        return [.. Attributes.Where(attribute => !neverRead.Contains(attribute.LdapName)).Select(attribute => attribute.Offered)];
    }

    public static string KindFilter(AdminQueryObjectKind kind) => kind switch
    {
        AdminQueryObjectKind.Users => "(&(objectCategory=person)(objectClass=user))",
        AdminQueryObjectKind.Computers => "(objectCategory=computer)",
        AdminQueryObjectKind.Groups => "(objectCategory=group)",
        _ => "(&(objectCategory=person)(objectClass=contact))",
    };

    /// <summary>What's wrong with the query's shape (kinds, counts, attributes, operators and values), or null when it's well formed.</summary>
    public static string? Check(AdminCustomQuery? query)
    {
        if (query is null || !Enum.IsDefined(query.Kind) || !Enum.IsDefined(query.Match) ||
            query.Groups is not { Count: > 0 and <= AdminCustomQuery.MaxGroups } ||
            query.Groups.Any(group => group is null || !Enum.IsDefined(group.Match) || group.Conditions is not { Count: > 0 and <= AdminCustomQuery.MaxConditions } ||
                group.Conditions.Any(condition => condition is null || condition.Attribute is null)))
        {
            return $"A query needs 1 to {AdminCustomQuery.MaxGroups} groups of 1 to {AdminCustomQuery.MaxConditions} conditions each.";
        }

        foreach (var condition in query.Groups.SelectMany(group => group.Conditions))
        {
            if (Check(query.Kind, condition, out _) is { } problem)
            {
                return problem;
            }
        }

        return null;
    }

    /// <summary>
    /// The query as LDAP runs it, or why it can't run: a shape <see cref="Check"/> refuses, an attribute the broker policy
    /// hides, or a group that doesn't exist (or the admin can't see).
    /// </summary>
    public async Task<(CompiledQuery? Query, string? Problem)> CompileAsync(
        DirectoryAccount admin, string title, AdminCustomQuery? query, DateTimeOffset now, CancellationToken cancellationToken)
    {
        if (Check(query) is { } problem)
        {
            return (null, problem);
        }

        var neverRead = objects.Rules.NeverRead;
        var groupDns = new Dictionary<Guid, string>();
        var used = new List<QueryAttribute>();
        var groups = new List<string>();
        foreach (var group in query!.Groups)
        {
            var terms = new List<string>();
            foreach (var condition in group.Conditions)
            {
                Check(query.Kind, condition, out var checkedCondition);
                var (attribute, value) = checkedCondition!.Value;
                if (neverRead.Contains(attribute.LdapName))
                {
                    return (null, $"{attribute.Offered.Label} is hidden by the broker policy, so queries can't use it.");
                }

                if (attribute.Offered.Type == AdminQueryValueType.Group)
                {
                    var id = Guid.ParseExact(value!, "D");
                    if (!groupDns.TryGetValue(id, out var dn))
                    {
                        if (await objects.Directory.ReadAsync(admin, AdminTarget.FromGuid(id), ["objectGUID", "objectClass"], AdminObjects.MaxValues, cancellationToken) is not { } entry ||
                            AdminObjectText.KindOf(entry.Texts("objectClass")) != AdminObjectKind.Group)
                        {
                            return (null, "A group in the query doesn't exist anymore, or you can't see it.");
                        }

                        groupDns[id] = dn = entry.DistinguishedName;
                    }

                    value = dn;
                }

                terms.Add(Term(attribute, condition.Operator, value, now));
                if (attribute.Offered.Type is AdminQueryValueType.Text or AdminQueryValueType.Number or AdminQueryValueType.Days &&
                    used.All(existing => existing.LdapName != attribute.LdapName))
                {
                    used.Add(attribute);
                }
            }

            groups.Add(Combine(group.Match, terms));
        }

        var filter = $"(&{KindFilter(query.Kind)}{Combine(query.Match, groups)})";
        var columns = used.Take(MaxColumns).Select(Column).ToList();
        return (new CompiledQuery(title, filter, columns, [.. used.Select(attribute => attribute.LdapName)]), null);
    }

    private static string Combine(AdminQueryMatch match, List<string> terms) =>
        terms.Count == 1 ? terms[0] : $"({(match == AdminQueryMatch.All ? '&' : '|')}{string.Concat(terms)})";

    private static string Term(QueryAttribute attribute, AdminQueryOperator op, string? value, DateTimeOffset now)
    {
        var name = attribute.LdapName;
        var escaped = value is null ? string.Empty : LdapFilter.Escape(value);
        var fileTime = attribute.Offered.Type == AdminQueryValueType.Days && attribute.IsFileTime;
        string Cutoff() => fileTime
            ? QueryText.FileTime(now.AddDays(-int.Parse(value!, NumberStyles.None, CultureInfo.InvariantCulture)))
            : QueryText.GeneralizedTime(now.AddDays(-int.Parse(value!, NumberStyles.None, CultureInfo.InvariantCulture)));

        return op switch
        {
            AdminQueryOperator.Is => $"({name}={escaped})",
            AdminQueryOperator.IsNot => $"(!({name}={escaped}))",
            AdminQueryOperator.Contains => $"({name}=*{escaped}*)",
            AdminQueryOperator.StartsWith => $"({name}={escaped}*)",
            AdminQueryOperator.EndsWith => $"({name}=*{escaped})",
            // A FILETIME of 0 means "never" (pwdLastSet 0 is "must change at next sign-in").
            AdminQueryOperator.Present when fileTime => $"({name}>=1)",
            AdminQueryOperator.Present => $"({name}=*)",
            AdminQueryOperator.NotPresent when fileTime => $"(|(!({name}=*))({name}=0))",
            AdminQueryOperator.NotPresent => $"(!({name}=*))",
            AdminQueryOperator.AtLeast => $"({name}>={escaped})",
            AdminQueryOperator.AtMost => $"({name}<={escaped})",
            AdminQueryOperator.OlderThanDays when fileTime => $"(&({name}>=1)({name}<={Cutoff()}))",
            AdminQueryOperator.OlderThanDays => $"({name}<={Cutoff()})",
            AdminQueryOperator.NewerThanDays => $"({name}>={Cutoff()})",
            AdminQueryOperator.FlagSet => $"({name}:{QueryText.BitAnd}:={attribute.Flags![value!].ToString(CultureInfo.InvariantCulture)})",
            AdminQueryOperator.FlagNotSet => $"(!({name}:{QueryText.BitAnd}:={attribute.Flags![value!].ToString(CultureInfo.InvariantCulture)}))",
            AdminQueryOperator.MemberOf => $"({name}={escaped})",
            AdminQueryOperator.NotMemberOf => $"(!({name}={escaped}))",
            AdminQueryOperator.MemberOfNested => $"({name}:{QueryText.InChain}:={escaped})",
            _ => throw new ArgumentOutOfRangeException(nameof(op)),
        };
    }

    /// <summary>Checks one condition; on success <paramref name="checkedCondition"/> has the attribute and the normalized value (null for operators without one).</summary>
    private static string? Check(AdminQueryObjectKind kind, AdminQueryCondition condition, out (QueryAttribute Attribute, string? Value)? checkedCondition)
    {
        checkedCondition = null;
        var attribute = Attributes.FirstOrDefault(candidate => string.Equals(candidate.Offered.Name, condition.Attribute, StringComparison.OrdinalIgnoreCase));
        if (attribute is null)
        {
            return "The query uses an attribute the builder doesn't offer.";
        }

        var label = attribute.Offered.Label;
        if (!attribute.Offered.Kinds.Contains(kind))
        {
            return $"{label} doesn't apply to {Noun(kind)}.";
        }

        if (!Enum.IsDefined(condition.Operator) || !attribute.Offered.Operators.Contains(condition.Operator))
        {
            return $"{label} can't be compared that way.";
        }

        var text = condition.Value;
        if (condition.Operator is AdminQueryOperator.Present or AdminQueryOperator.NotPresent)
        {
            if (!string.IsNullOrEmpty(text))
            {
                return $"{label}: \"has a value\" and \"has no value\" don't take a value.";
            }

            checkedCondition = (attribute, null);
            return null;
        }

        text = text?.Trim();
        string? value = attribute.Offered.Type switch
        {
            AdminQueryValueType.Text when text is { Length: > 0 and <= AdminCustomQuery.MaxValueLength } && !text.Any(char.IsControl) => text,
            AdminQueryValueType.Number when long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var number) =>
                number.ToString(CultureInfo.InvariantCulture),
            AdminQueryValueType.Days when int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var days) && days <= MaxDays =>
                days.ToString(CultureInfo.InvariantCulture),
            AdminQueryValueType.Flag => attribute.Flags!.Keys.FirstOrDefault(key => string.Equals(key, text, StringComparison.OrdinalIgnoreCase)),
            AdminQueryValueType.Group when Guid.TryParseExact(text, "D", out var id) && id != Guid.Empty => id.ToString("D"),
            _ => null,
        };

        if (value is null)
        {
            return attribute.Offered.Type switch
            {
                AdminQueryValueType.Text => $"{label}: enter 1 to {AdminCustomQuery.MaxValueLength} characters.",
                AdminQueryValueType.Number => $"{label}: enter a whole number.",
                AdminQueryValueType.Days => $"{label}: enter a number of days from 0 to {MaxDays}.",
                AdminQueryValueType.Flag => $"{label}: choose one of the flags offered.",
                AdminQueryValueType.Group => $"{label}: choose a group.",
                _ => $"{label} can't be compared that way.",
            };
        }

        checkedCondition = (attribute, value);
        return null;
    }

    private static string Noun(AdminQueryObjectKind kind) => kind switch
    {
        AdminQueryObjectKind.Users => "users",
        AdminQueryObjectKind.Computers => "computers",
        AdminQueryObjectKind.Groups => "groups",
        _ => "contacts",
    };

    private static CompiledColumn Column(QueryAttribute attribute)
    {
        var name = attribute.LdapName;
        return attribute.Offered.Type == AdminQueryValueType.Days
            ? new CompiledColumn(new AdminQueryColumn(attribute.Offered.Label, AdminQueryColumnType.Date), [name],
                attribute.IsFileTime ? entry => QueryText.FileTimeCell(entry, name) : entry => QueryText.GeneralizedCell(entry, name))
            : new CompiledColumn(new AdminQueryColumn(attribute.Offered.Label, AdminQueryColumnType.Text), [name], entry => QueryText.ListCell(entry, name));
    }

    private static QueryAttribute Text(string name, string label, IReadOnlyList<AdminQueryObjectKind> kinds) =>
        new(new AdminQueryField(name, label, AdminQueryValueType.Text, TextOperators, kinds), name);

    private static QueryAttribute Days(string name, string label, IReadOnlyList<AdminQueryObjectKind> kinds, bool fileTime) =>
        new(new AdminQueryField(name, label, AdminQueryValueType.Days, DaysOperators, kinds), name, fileTime);

    private static QueryAttribute Flags(string name, string ldapName, string label, IReadOnlyList<AdminQueryObjectKind> kinds, (string Value, string Label, long Bit)[] choices) =>
        new(new AdminQueryField(name, label, AdminQueryValueType.Flag, FlagOperators, kinds, [.. choices.Select(choice => new AdminQueryChoice(choice.Value, choice.Label))]),
            ldapName, Flags: choices.ToDictionary(choice => choice.Value, choice => choice.Bit, StringComparer.Ordinal));
}
