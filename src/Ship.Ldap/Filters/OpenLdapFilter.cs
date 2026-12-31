namespace Ship.Ldap.Filters;

/// <summary>
/// Rewrites the Active Directory filters Ship.Broker.Core builds into OpenLDAP's schema: users are inetOrgPerson, the login
/// name is uid, groups are groupOfNames, groupOfUniqueNames or posixGroup, and "disabled" is ppolicy's permanent lock.
/// Anything with no counterpart is refused (an exception) or made to match nothing, so a filter never widens.
/// </summary>
internal static class OpenLdapFilter
{
    /// <summary>LDAP_MATCHING_RULE_BIT_AND.</summary>
    public const string BitAndRule = "1.2.840.113556.1.4.803";

    /// <summary>LDAP_MATCHING_RULE_IN_CHAIN.</summary>
    public const string InChainRule = "1.2.840.113556.1.4.1941";

    /// <summary>ppolicy's pwdAccountLockedTime value for "locked until an administrator unlocks it", SHIP's "disabled".</summary>
    public const string PermanentLock = "000001010000Z";

    /// <summary>People SHIP can sign in: inetOrgPerson entries with a login name (address-book entries often have none).</summary>
    public static LdapFilterNode Users { get; } = new AndFilter([LdapFilterNode.Equal("objectClass", "inetOrgPerson"), new PresentFilter("uid")]);

    public static LdapFilterNode Groups { get; } = new OrFilter(
    [
        LdapFilterNode.Equal("objectClass", "groupOfNames"),
        LdapFilterNode.Equal("objectClass", "groupOfUniqueNames"),
        LdapFilterNode.Equal("objectClass", "posixGroup"),
    ]);

    /// <summary>Active Directory attributes with no OpenLDAP counterpart: any test on them matches nothing.</summary>
    private static readonly HashSet<string> NoCounterpart = new(StringComparer.OrdinalIgnoreCase)
    {
        "isCriticalSystemObject", "adminCount", "userAccountControl", "proxyAddresses", "adminDescription", "objectSid",
        "objectGUID", "msDS-User-Account-Control-Computed", "lDAPDisplayName", "lastLogonTimestamp",
    };

    /// <summary>The DNs of in-chain group tests in <paramref name="filter"/>, which the caller resolves to their nested groups.</summary>
    public static IReadOnlyList<string> InChainGroups(LdapFilterNode filter)
    {
        var groups = new List<string>();
        Collect(filter);
        return groups;

        void Collect(LdapFilterNode node)
        {
            switch (node)
            {
                case AndFilter and:
                    and.Children.ToList().ForEach(Collect);
                    break;
                case OrFilter or:
                    or.Children.ToList().ForEach(Collect);
                    break;
                case NotFilter not:
                    Collect(not.Child);
                    break;
                case ExtensibleFilter { MatchingRule: InChainRule } chain:
                    groups.Add(chain.Text);
                    break;
            }
        }
    }

    /// <param name="map">The OpenLDAP name for an attribute SHIP knows by its Active Directory name; null when there is none.</param>
    /// <param name="members">For each in-chain group (<see cref="InChainGroups"/>), a filter matching exactly its members, nested ones included.</param>
    /// <exception cref="NotSupportedException">The filter uses an Active Directory matching rule SHIP can't express here.</exception>
    public static LdapFilterNode Translate(LdapFilterNode filter, Func<string, string?> map, IReadOnlyDictionary<string, LdapFilterNode> members)
    {
        ArgumentNullException.ThrowIfNull(filter);
        ArgumentNullException.ThrowIfNull(map);
        ArgumentNullException.ThrowIfNull(members);
        return filter switch
        {
            AndFilter and => new AndFilter([.. and.Children.Select(child => Translate(child, map, members))]),
            OrFilter or => new OrFilter([.. or.Children.Select(child => Translate(child, map, members))]),
            NotFilter not => new NotFilter(Translate(not.Child, map, members)),
            PresentFilter present => Attribute(present.Attribute, map) is { } name ? present with { Attribute = name } : LdapFilterNode.False,
            CompareFilter compare => TranslateCompare(compare, map),
            SubstringFilter substring => Attribute(substring.Attribute, map) is { } name ? substring with { Attribute = name } : LdapFilterNode.False,
            ExtensibleFilter extensible => TranslateExtensible(extensible, members),
            _ => throw new NotSupportedException($"Unknown filter {filter.GetType().Name}."),
        };
    }

    private static LdapFilterNode TranslateCompare(CompareFilter compare, Func<string, string?> map)
    {
        if (compare.Operator == FilterOperator.Equal && string.Equals(compare.Attribute, "objectCategory", StringComparison.OrdinalIgnoreCase))
        {
            return compare.Text.ToLowerInvariant() switch
            {
                "person" => LdapFilterNode.Equal("objectClass", "person"),
                "group" => Groups,
                _ => LdapFilterNode.False,
            };
        }

        if (compare.Operator == FilterOperator.Equal && string.Equals(compare.Attribute, "objectClass", StringComparison.OrdinalIgnoreCase))
        {
            return compare.Text.ToLowerInvariant() switch
            {
                "user" => Users,
                "group" => Groups,
                "attributeschema" => LdapFilterNode.False,
                _ => compare,
            };
        }

        return Attribute(compare.Attribute, map) is { } name ? compare with { Attribute = name } : LdapFilterNode.False;
    }

    private static LdapFilterNode TranslateExtensible(ExtensibleFilter extensible, IReadOnlyDictionary<string, LdapFilterNode> members)
    {
        if (extensible is { MatchingRule: BitAndRule, DnAttributes: false } &&
            string.Equals(extensible.Attribute, "userAccountControl", StringComparison.OrdinalIgnoreCase) && extensible.Text == "2")
        {
            // ACCOUNTDISABLE is ppolicy's permanent lock.
            return LdapFilterNode.Equal("pwdAccountLockedTime", PermanentLock);
        }

        if (extensible is { MatchingRule: InChainRule, DnAttributes: false } &&
            string.Equals(extensible.Attribute, "memberOf", StringComparison.OrdinalIgnoreCase))
        {
            // Resolved by the caller from member, uniqueMember and memberUid, so it doesn't depend on the memberOf overlay
            // (which can't follow posixGroup or groupOfUniqueNames, and when it isn't running would hide nobody).
            return members.TryGetValue(extensible.Text, out var resolved)
                ? resolved
                : throw new NotSupportedException("The in-chain group wasn't resolved.");
        }
        throw new NotSupportedException($"The matching rule {extensible.MatchingRule} has no OpenLDAP counterpart.");
    }

    private static string? Attribute(string attribute, Func<string, string?> map) =>
        NoCounterpart.Contains(attribute) ? null : map(attribute);
}
