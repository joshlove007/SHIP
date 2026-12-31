namespace Ship.Portal.Apps;

/// <summary>One thing to type into an app, with a copy button on the page.</summary>
internal sealed record AppSetting(string Label, string Value, string? Help = null);

/// <summary>How to fill in one app's LDAP form.</summary>
internal sealed record AppRecipe(string App, string Where, IReadOnlyList<AppSetting> Settings);

/// <summary>
/// What an LDAP app needs to know about the directory, written the way Active Directory and Samba AD answer: the server, the
/// base DN to search from, who may bind, and filters for people and groups. The bind password is never part of this.
/// </summary>
internal sealed record LdapAppSettings(string Host, int Port, bool Ldaps, string BaseDn, string BindDn)
{
    public const int LdapsPort = 636;
    public const int StartTlsPort = 389;

    /// <summary>Only enabled people: not a disabled account, not a computer.</summary>
    public const string UserFilter = "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))";

    public const string GroupFilter = "(objectClass=group)";

    public const string UserNameAttribute = "sAMAccountName";

    public const string MailAttribute = "mail";

    public const string DisplayNameAttribute = "displayName";

    public const string MemberAttribute = "member";

    /// <summary>The filter an app uses to log someone in by the name they type (a <c>%s</c>, <c>%uid</c> or <c>{0}</c> in the app's own form).</summary>
    public static string LoginFilter(string placeholder) => $"(&{UserFilter}({UserNameAttribute}={placeholder}))";

    public string Url => $"{(Ldaps ? "ldaps" : "ldap")}://{Host}:{Port}";

    /// <summary>Host and port from what's known about the directory; an LDAPS port unless the admin says otherwise.</summary>
    public static LdapAppSettings For(string? machineName, string? domainName, string baseDn, string bindDn, string? hostOverride = null, int? portOverride = null, bool ldaps = true)
    {
        var host = !string.IsNullOrWhiteSpace(hostOverride) ? hostOverride.Trim() : Fqdn(machineName, domainName);
        return new LdapAppSettings(host, portOverride is > 0 and <= 65535 ? portOverride.Value : ldaps ? LdapsPort : StartTlsPort, ldaps, baseDn, bindDn);
    }

    /// <summary>The server's name with its domain, when the broker reported both and the name isn't already complete.</summary>
    public static string Fqdn(string? machineName, string? domainName)
    {
        var machine = (machineName ?? string.Empty).Trim().TrimEnd('.');
        var domain = (domainName ?? string.Empty).Trim().Trim('.');
        return machine.Length == 0 ? "your-directory-server"
            : machine.Contains('.', StringComparison.Ordinal) || domain.Length == 0 ? machine.ToLowerInvariant()
            : $"{machine}.{domain}".ToLowerInvariant();
    }

    /// <summary>The settings every LDAP app asks for, in the order they usually appear.</summary>
    public IReadOnlyList<AppSetting> General() =>
    [
        new("Server", Host, "Use the name your apps can reach, not necessarily this one."),
        new("Port", Port.ToString(System.Globalization.CultureInfo.InvariantCulture)),
        new("Encryption", Ldaps ? "LDAPS (TLS)" : "StartTLS", Ldaps ? "Turn on TLS or SSL for the connection. Your apps must trust the directory's certificate." : null),
        new("Base DN", BaseDn, "Where the app searches for people and groups."),
        new("Bind DN (the account to sign in as)", BindDn, "Read-only: it can look people up and change nothing."),
        new("User filter", UserFilter, "Only enabled people."),
        new("Group filter", GroupFilter),
        new("User name attribute", UserNameAttribute, "What people type to sign in."),
        new("Group member attribute", MemberAttribute),
    ];

    /// <summary>A few apps people connect, each with what to type where.</summary>
    public IReadOnlyList<AppRecipe> Recipes() =>
    [
        new("Jellyfin", "Dashboard, Plugins, LDAP-Auth (install the LDAP-Auth plugin first)",
        [
            new("LDAP Server", Host),
            new("LDAP Port", Port.ToString(System.Globalization.CultureInfo.InvariantCulture)),
            new("Secure LDAP", Ldaps ? "On" : "Off", Ldaps ? null : "Use StartTLS if the plugin offers it."),
            new("LDAP Bind User", BindDn),
            new("LDAP Base DN for searches", BaseDn),
            new("LDAP Search Filter", UserFilter),
            new("LDAP Search Attributes", $"{UserNameAttribute}, {MailAttribute}, {DisplayNameAttribute}"),
            new("LDAP Username Attribute", UserNameAttribute),
        ]),
        new("Nextcloud", "Apps, LDAP user and group backend, then Settings, Administration, LDAP/AD integration",
        [
            new("Server (Host)", Host),
            new("Port", Port.ToString(System.Globalization.CultureInfo.InvariantCulture), Ldaps ? "Host as ldaps://" + Host + " if the form asks for a scheme." : null),
            new("User DN", BindDn),
            new("Base DN", BaseDn),
            new("Users, edit LDAP query", UserFilter),
            new("Login attributes, edit LDAP query", LoginFilter("%uid")),
            new("Groups, edit LDAP query", GroupFilter),
        ]),
        new("Gitea", "Site Administration, Identity and access, Authentication sources, Add (LDAP via BindDN)",
        [
            new("Security Protocol", Ldaps ? "LDAPS" : "StartTLS"),
            new("Host", Host),
            new("Port", Port.ToString(System.Globalization.CultureInfo.InvariantCulture)),
            new("Bind DN", BindDn),
            new("User Search Base", BaseDn),
            new("User Filter", LoginFilter("%[1]s")),
            new("Username Attribute", UserNameAttribute),
            new("Email Attribute", MailAttribute),
        ]),
        new("Portainer", "Settings, Authentication, LDAP",
        [
            new("LDAP Server", $"{Host}:{Port}"),
            new("Reader DN", BindDn),
            new("TLS", Ldaps ? "On (tick \"Use TLS\")" : "Off", Ldaps ? "Untick \"Skip verification of server certificate\" once the certificate is trusted." : null),
            new("User search, Base DN", BaseDn),
            new("User search, Username attribute", UserNameAttribute),
            new("User search, Filter", UserFilter),
            new("Group search, Base DN", BaseDn),
            new("Group search, Filter", GroupFilter),
            new("Group search, Group attribute", MemberAttribute),
        ]),
    ];
}
