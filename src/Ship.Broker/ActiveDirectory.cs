using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Net.NetworkInformation;
using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.Options;
using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Registration;

namespace Ship.Broker;

/// <summary>
/// Active Directory on the local domain controller, over a signed and sealed LDAP connection to localhost. This file holds
/// what every feature shares: account lookups, the connection, and the two identities a call can run as.
/// <see cref="AsBroker"/> uses the broker's own rights (LocalSystem, which acts as the DC's computer account) and is only
/// for what users can't do themselves; <see cref="AsUser"/> acts as the signed-in user through S4U, so AD's own
/// permissions decide. Each feature's calls are in <c>ActiveDirectory.&lt;Feature&gt;.cs</c>; the decisions about what
/// may be done are in Ship.Broker.Core, never here.
/// </summary>
internal sealed partial class ActiveDirectory : IAccountDirectory
{
    private const int AccountDisabled = 0x2;
    private const int NormalAccount = 0x200;
    private const int DontExpirePassword = PasswordFlags.DontExpirePassword;
    private const string UsersFilter = "(&(objectCategory=person)(objectClass=user))";

    private static readonly string[] AccountAttributes =
        ["objectSid", "objectGUID", "sAMAccountName", "userPrincipalName", "displayName", "userAccountControl", "memberOf"];

    private static readonly TimeSpan UpnSuffixRefresh = TimeSpan.FromHours(1);
    private static readonly TimeSpan UpnSuffixRetry = TimeSpan.FromMinutes(5);

    private readonly AppAccountRecords _appAccounts;
    private readonly ILogger<ActiveDirectory> _logger;
    private readonly IOptionsMonitor<RegistrationPolicy> _registration;
    private readonly string _dnsDomain = IPGlobalProperties.GetIPGlobalProperties().DomainName;
    private readonly Lazy<string> _baseDn;
    private readonly Lock _suffixGate = new();
    private (string[] Suffixes, DateTimeOffset NextRead) _forestSuffixes = ([], DateTimeOffset.MinValue);
    private bool _suffixReadFailed;

    public ActiveDirectory(ILogger<ActiveDirectory> logger, IOptionsMonitor<RegistrationPolicy> registration, AppAccountRecords appAccounts)
    {
        _appAccounts = appAccounts;
        _logger = logger;
        _registration = registration;
        // PublicationOnly: a failed first lookup (DC still starting) is retried instead of cached forever.
        _baseDn = new Lazy<string>(ReadDefaultNamingContext, LazyThreadSafetyMode.PublicationOnly);
    }

    public Task<DirectoryAccount?> FindByLoginAsync(string login, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection => FindUserByLogin(connection, login, AccountAttributes) is { } entry ? ToAccount(entry) : null), cancellationToken);

    public Task<DirectoryAccount?> FindBySidAsync(string sid, CancellationToken cancellationToken) =>
        Task.Run(() => NormalizeSid(sid) is { } normalized
            ? AsBroker(connection => FindUserBySid(connection, normalized, AccountAttributes) is { } entry ? ToAccount(entry) : null)
            : null, cancellationToken);

    public Task<PersonNames> ReadNamesAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        Task.Run(() => NormalizeSid(account.Sid) is { } normalized
            ? AsBroker(connection => FindUserBySid(connection, normalized, ["givenName", "sn"]) is { } entry
                ? new PersonNames(Text(entry, "givenName"), Text(entry, "sn"))
                : new PersonNames(null, null))
            : new PersonNames(null, null), cancellationToken);

    /// <summary>Runs <paramref name="action"/> on a connection bound with the broker's own rights.</summary>
    private static T AsBroker<T>(Func<LdapConnection, T> action)
    {
        using var connection = Open();
        return action(connection);
    }

    /// <summary>
    /// Runs <paramref name="action"/> on a connection bound as <paramref name="account"/>, through S4U: a logon for the
    /// user without their password, valid only on this machine.
    /// </summary>
    private T AsUser<T>(DirectoryAccount account, Func<LdapConnection, T> action)
    {
        using var identity = S4UIdentity(account);
        return WindowsIdentity.RunImpersonated(identity.AccessToken, () => AsBroker(action));
    }

    /// <summary>
    /// The S4U logon for <paramref name="account"/>. Windows resolves <c>sam@dns-domain</c> itself, and another account
    /// whose explicit UPN is that same name would win, so the token's SID must match the account the session proved.
    /// </summary>
    private WindowsIdentity S4UIdentity(DirectoryAccount account)
    {
        var identity = new WindowsIdentity($"{account.SamAccountName}@{_dnsDomain}");
        if (string.Equals(identity.User?.Value, account.Sid, StringComparison.OrdinalIgnoreCase))
        {
            return identity;
        }

        var resolved = identity.User?.Value ?? "no SID";
        identity.Dispose();
        LogS4UMismatch(_logger, account.SamAccountName, account.Sid, resolved);
        throw new InvalidOperationException($"The Windows logon for {account.SamAccountName} resolved to another account.");
    }

    [LoggerMessage(EventId = 1008, Level = LogLevel.Error, Message = "The Windows logon for {Account} ({Sid}) resolved to another account ({Resolved}), so the request was refused. Another account's UPN probably equals {Account}@ the AD DNS domain.")]
    private static partial void LogS4UMismatch(ILogger logger, string account, string sid, string resolved);

    /// <summary>LDAP to the local DC with Kerberos/NTLM as the current (or impersonated) identity, signed and sealed.</summary>
    private static LdapConnection Open()
    {
        var connection = new LdapConnection(new LdapDirectoryIdentifier("localhost", 389))
        {
            AuthType = AuthType.Negotiate,
            Timeout = TimeSpan.FromSeconds(15),
        };
        connection.SessionOptions.ProtocolVersion = 3;
        connection.SessionOptions.Signing = true;
        connection.SessionOptions.Sealing = true;
        connection.Bind();
        return connection;
    }

    private static string ReadDefaultNamingContext() => AsBroker(connection =>
    {
        var response = (SearchResponse)connection.SendRequest(new SearchRequest(null, "(objectClass=*)", SearchScope.Base, "defaultNamingContext"));
        return Text(response.Entries[0], "defaultNamingContext") ?? throw new InvalidOperationException("The DC didn't report its naming context.");
    });

    /// <summary>
    /// The one user whose sAMAccountName or userPrincipalName is <paramref name="login"/>, or null. When name@suffix matches
    /// one account by its UPN and another by its sAMAccountName, the explicit UPN wins, as it does for Windows sign-in.
    /// </summary>
    private SearchResultEntry? FindUserByLogin(LdapConnection connection, string login, string[] attributes)
    {
        var requested = attributes.Contains("userPrincipalName", StringComparer.OrdinalIgnoreCase) ? attributes : [.. attributes, "userPrincipalName"];
        var response = (SearchResponse)connection.SendRequest(new SearchRequest(_baseDn.Value, LoginFilter(connection, login), SearchScope.Subtree, requested));
        var entries = response.Entries.Cast<SearchResultEntry>().ToList();
        if (entries.Count > 1)
        {
            entries = [.. entries.Where(entry => string.Equals(Text(entry, "userPrincipalName"), login, StringComparison.OrdinalIgnoreCase))];
        }

        return entries.Count == 1 ? entries[0] : null;
    }

    /// <summary>The SID in its canonical form, or null when it isn't one. Checked before anything is sent to AD.</summary>
    private static string? NormalizeSid(string sid)
    {
        try
        {
            return new SecurityIdentifier(sid).Value;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    /// <summary>The user with this SID (as returned by <see cref="NormalizeSid"/>), or null.</summary>
    private static SearchResultEntry? FindUserBySid(LdapConnection connection, string sid, string[] attributes)
    {
        try
        {
            var response = (SearchResponse)connection.SendRequest(new SearchRequest($"<SID={sid}>", UsersFilter, SearchScope.Base, attributes));
            return response.Entries.Count == 1 ? response.Entries[0] : null;
        }
        catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.NoSuchObject)
        {
            return null;
        }
    }

    /// <summary>
    /// Users whose sAMAccountName or userPrincipalName is <paramref name="login"/>, or whose sAMAccountName is the name
    /// before a suffix the directory knows as its own (<see cref="UpnSuffixes"/>).
    /// </summary>
    private string LoginFilter(LdapConnection connection, string login)
    {
        var escaped = LdapFilter.Escape(login);
        var terms = $"(sAMAccountName={escaped})(userPrincipalName={escaped})";
        // name@<AD DNS domain> is the implicit UPN even when the account's UPN uses another suffix; name@<UPN suffix> is
        // what people type when that's their email domain. Decoy questions follow the same rule (LoginName.LookupKey).
        if (login.Contains('@', StringComparison.Ordinal) && LoginName.LookupKey(login, UpnSuffixes(connection)) is var name && name.Length != login.Length)
        {
            terms += $"(sAMAccountName={LdapFilter.Escape(name)})";
        }

        return $"(&(objectCategory=person)(objectClass=user)(|{terms}))";
    }

    /// <summary>
    /// The AD DNS domain, the forest's alternate UPN suffixes (uPNSuffixes on CN=Partitions, read as the broker and kept for
    /// an hour) and the registration suffix while registration is available (<see cref="DirectorySuffixes.Known"/>). If the
    /// forest's list can't be read, the rest is used and the read is retried a few minutes later; the failure is logged once
    /// until a read works again.
    /// </summary>
    private string[] UpnSuffixes(LdapConnection? connection)
    {
        var now = DateTimeOffset.UtcNow;
        string[] forest;
        lock (_suffixGate)
        {
            forest = _forestSuffixes.Suffixes;
            if (now < _forestSuffixes.NextRead)
            {
                return Combine(forest);
            }
        }

        try
        {
            forest = connection is null ? AsBroker(ReadForestUpnSuffixes) : ReadForestUpnSuffixes(connection);
            lock (_suffixGate)
            {
                _forestSuffixes = (forest, now + UpnSuffixRefresh);
                _suffixReadFailed = false;
            }
        }
        catch (Exception ex) when (ex is DirectoryOperationException or LdapException or InvalidOperationException)
        {
            bool first;
            lock (_suffixGate)
            {
                _forestSuffixes = (_forestSuffixes.Suffixes, now + UpnSuffixRetry);
                first = !_suffixReadFailed;
                _suffixReadFailed = true;
            }

            if (first)
            {
                LogUpnSuffixesUnreadable(_logger, ex);
            }
        }

        return Combine(forest);

        string[] Combine(string[] fromForest) => DirectorySuffixes.Known(_dnsDomain, _registration, fromForest);
    }

    private static string[] ReadForestUpnSuffixes(LdapConnection connection)
    {
        var root = (SearchResponse)connection.SendRequest(new SearchRequest(null, "(objectClass=*)", SearchScope.Base, "configurationNamingContext"));
        var configuration = Text(root.Entries[0], "configurationNamingContext") ?? throw new InvalidOperationException("The DC didn't report its configuration naming context.");
        var partitions = (SearchResponse)connection.SendRequest(new SearchRequest($"CN=Partitions,{configuration}", "(objectClass=*)", SearchScope.Base, "uPNSuffixes"));
        return partitions.Entries.Count == 1 ? Texts(partitions.Entries[0], "uPNSuffixes") : [];
    }

    [LoggerMessage(EventId = 6118, Level = LogLevel.Warning, Message = "The forest's UPN suffixes couldn't be read, so names are matched with the AD DNS domain and the registration suffix only until they can.")]
    private static partial void LogUpnSuffixesUnreadable(ILogger logger, Exception exception);

    private DirectoryAccount ToAccount(SearchResultEntry entry)
    {
        var sid = new SecurityIdentifier(Bytes(entry, "objectSid") ?? throw new InvalidOperationException("Account has no objectSid."), 0).Value;
        var sam = Text(entry, "sAMAccountName") ?? throw new InvalidOperationException("Account has no sAMAccountName.");
        var flags = UserAccountControl(entry);
        return new DirectoryAccount(
            sid,
            sam,
            Text(entry, "userPrincipalName") ?? $"{sam}@{_dnsDomain}",
            Text(entry, "displayName") ?? sam,
            entry.DistinguishedName,
            // Every account has userAccountControl: one that can't be read counts as disabled.
            flags is { } known && (known & AccountDisabled) == 0,
            Bytes(entry, "objectGUID") is { Length: 16 } guid ? new Guid(guid) : null)
        {
            StatusUnreadable = flags is null,
            IsAppAccount = _appAccounts.IsAppAccount(entry.DistinguishedName, Texts(entry, "memberOf"), DnOf),
        };
    }

    /// <summary>
    /// What an entry's pwdLastSet, msDS-UserPasswordExpiryTimeComputed and userAccountControl say about its password.
    /// pwdLastSet = 0 means "must change at next sign-in"; a computed expiry of Int64.MaxValue means it never expires.
    /// </summary>
    private static (bool MustChange, bool NeverExpires) PasswordState(SearchResultEntry entry)
    {
        // Windows ignores pwdLastSet = 0 while "password never expires" is set, so that flag wins over "must change".
        // A userAccountControl that can't be read is taken as no flags: the stricter reading.
        var flags = UserAccountControl(entry) ?? 0;
        var neverExpiresFlag = (flags & DontExpirePassword) != 0;
        var mustChange = PasswordFlags.MustChange(Text(entry, "pwdLastSet"), flags);
        var neverExpires = !mustChange && (neverExpiresFlag ||
            Text(entry, "msDS-UserPasswordExpiryTimeComputed") == long.MaxValue.ToString(CultureInfo.InvariantCulture));
        return (mustChange, neverExpires);
    }

    /// <summary>userAccountControl, or null when it's missing or can't be read.</summary>
    private static int? UserAccountControl(SearchResultEntry entry) => AccountAttributeText.UserAccountControl(Text(entry, "userAccountControl"));

    /// <summary>
    /// A new password as unicodePwd takes it: in quotes, as UTF-16LE. AD only accepts it over an encrypted connection
    /// (<see cref="Open"/> seals it). Callers clear the bytes when they're done.
    /// </summary>
    private static byte[] UnicodePwd(string password) => Encoding.Unicode.GetBytes($"\"{password}\"");

    /// <summary>Replaces one attribute's values; with no value it removes the attribute (and succeeds when it wasn't set).</summary>
    private static DirectoryAttributeModification Replace(string name, object? value)
    {
        var modification = new DirectoryAttributeModification { Name = name, Operation = DirectoryAttributeOperation.Replace };
        switch (value)
        {
            case byte[] bytes:
                modification.Add(bytes);
                break;
            case string text:
                modification.Add(text);
                break;
        }

        return modification;
    }

    private static string[] Texts(SearchResultEntry entry, string name) =>
        entry.Attributes.Contains(name) ? [.. entry.Attributes[name].GetValues(typeof(string)).Cast<string>()] : [];

    private static string? Text(SearchResultEntry entry, string name) => Texts(entry, name).FirstOrDefault();

    private static byte[]? Bytes(SearchResultEntry entry, string name) =>
        entry.Attributes.Contains(name) ? entry.Attributes[name].GetValues(typeof(byte[])).Cast<byte[]>().FirstOrDefault() : null;

    /// <summary>AD timestamps: 0 means "never/not set" and Int64.MaxValue means "doesn't expire".</summary>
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
}
