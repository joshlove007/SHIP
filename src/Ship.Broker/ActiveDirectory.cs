using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Ship.Broker.Core;
using Ship.Channel;

namespace Ship.Broker;

/// <summary>
/// Active Directory on the local domain controller. Lookups run as the broker (LocalSystem, which acts as the DC's
/// computer account). Profile reads run as the user themself through S4U, so AD's own permissions decide what they see.
/// </summary>
internal sealed partial class ActiveDirectory : IAccountDirectory
{
    private const int AccountDisabled = 0x2;
    private const int DontExpirePassword = 0x10000;

    private static readonly string[] AccountAttributes =
        ["objectSid", "sAMAccountName", "userPrincipalName", "displayName", "userAccountControl"];

    private static readonly string[] ProfileAttributes =
    [
        .. AccountAttributes,
        "givenName", "sn", "initials", "mail", "otherMailbox", "mobile", "title", "department", "company", "memberOf",
        "pwdLastSet", "msDS-UserPasswordExpiryTimeComputed", "jpegPhoto", "thumbnailPhoto",
    ];

    private readonly ILogger<ActiveDirectory> _logger;
    private readonly string _dnsDomain = IPGlobalProperties.GetIPGlobalProperties().DomainName;
    private readonly Lazy<string> _baseDn;

    public ActiveDirectory(ILogger<ActiveDirectory> logger)
    {
        _logger = logger;
        // PublicationOnly: a failed first lookup (DC still starting) is retried instead of cached forever.
        _baseDn = new Lazy<string>(ReadDefaultNamingContext, LazyThreadSafetyMode.PublicationOnly);
    }

    public Task<DirectoryAccount?> FindByLoginAsync(string login, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            var escaped = LdapFilter.Escape(login);
            var terms = $"(sAMAccountName={escaped})(userPrincipalName={escaped})";
            // name@<AD DNS domain> is the implicit UPN even when the account's UPN uses another suffix.
            var at = login.LastIndexOf('@');
            if (at > 0 && string.Equals(login[(at + 1)..], _dnsDomain, StringComparison.OrdinalIgnoreCase))
            {
                terms += $"(sAMAccountName={LdapFilter.Escape(login[..at])})";
            }

            using var connection = Open();
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(
                _baseDn.Value, $"(&(objectCategory=person)(objectClass=user)(|{terms}))", SearchScope.Subtree, AccountAttributes));
            return response.Entries.Count == 1 ? ToAccount(response.Entries[0]) : null;
        }, cancellationToken);

    public Task<DirectoryAccount?> FindBySidAsync(string sid, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            try
            {
                sid = new SecurityIdentifier(sid).Value;
            }
            catch (ArgumentException)
            {
                return null;
            }

            using var connection = Open();
            try
            {
                var response = (SearchResponse)connection.SendRequest(new SearchRequest(
                    $"<SID={sid}>", "(&(objectCategory=person)(objectClass=user))", SearchScope.Base, AccountAttributes));
                return response.Entries.Count == 1 ? ToAccount(response.Entries[0]) : null;
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.NoSuchObject)
            {
                return null;
            }
        }, cancellationToken);

    public Task<PasswordCheck> CheckPasswordAsync(DirectoryAccount account, string password, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            if (NativeMethods.LogonUser(account.SamAccountName, _dnsDomain, password, NativeMethods.LogonNetwork, NativeMethods.ProviderDefault, out var token))
            {
                token.Dispose();
                return PasswordCheck.Valid;
            }

            var error = Marshal.GetLastPInvokeError();
            token.Dispose();
            switch (error)
            {
                case NativeMethods.ErrorPasswordMustChange or NativeMethods.ErrorPasswordExpired:
                    return PasswordCheck.ChangeRequired;
                case NativeMethods.ErrorLogonFailure:
                    return PasswordCheck.Invalid;
                default:
                    // Disabled, locked out, logon hours and so on. The user gets the generic message; the admin gets the reason.
                    LogLogonRefused(_logger, account.SamAccountName, error, new System.ComponentModel.Win32Exception(error).Message);
                    return PasswordCheck.Invalid;
            }
        }, cancellationToken);

    public Task<UserProfile> ReadProfileAsUserAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            // S4U: a logon for the user without their password, valid only on this machine.
            using var identity = new WindowsIdentity($"{account.SamAccountName}@{_dnsDomain}");
            return WindowsIdentity.RunImpersonated(identity.AccessToken, () =>
            {
                using var connection = Open();
                var response = (SearchResponse)connection.SendRequest(new SearchRequest(
                    account.DistinguishedName, "(objectClass=user)", SearchScope.Base, ProfileAttributes));
                return ToProfile(response.Entries[0]);
            });
        }, cancellationToken);

    public Task<PasswordChangeOutcome> ChangePasswordAsync(DirectoryAccount account, string currentPassword, string newPassword, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            // The same call Ctrl+Alt+Del uses: checks the current password, applies the domain's rules, and works for
            // expired or must-change passwords. A null server means this DC.
            var result = NativeMethods.NetUserChangePassword(null, account.SamAccountName, currentPassword, newPassword);
            switch (result)
            {
                case 0:
                    return PasswordChangeOutcome.Changed;
                case NativeMethods.NerrPasswordTooShort:
                    return PasswordChangeOutcome.Rejected;
                case NativeMethods.ErrorInvalidPassword or NativeMethods.ErrorLogonFailure or NativeMethods.NerrUserNotFound:
                    return PasswordChangeOutcome.WrongCurrentPassword;
                case NativeMethods.ErrorAccessDenied:
                    return PasswordChangeOutcome.Denied;
                default:
                    LogPasswordChangeFailed(_logger, account.SamAccountName, result, new System.ComponentModel.Win32Exception(result).Message);
                    return PasswordChangeOutcome.WrongCurrentPassword;
            }
        }, cancellationToken);

    public Task<PasswordPolicy> GetPasswordPolicyAsync(CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            using var connection = Open();
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(
                _baseDn.Value, "(objectClass=*)", SearchScope.Base, "minPwdLength", "pwdProperties", "pwdHistoryLength", "minPwdAge", "maxPwdAge"));
            var entry = response.Entries[0];
            int Number(string name) => int.TryParse(Text(entry, name), CultureInfo.InvariantCulture, out var value) ? value : 0;
            // Ages are stored as negative 100 ns intervals; the most negative value means "never".
            TimeSpan? Age(string name) =>
                long.TryParse(Text(entry, name), CultureInfo.InvariantCulture, out var ticks) && ticks != long.MinValue && ticks != 0
                    ? TimeSpan.FromTicks(Math.Abs(ticks))
                    : null;
            const int complexityFlag = 0x1;
            return new PasswordPolicy(
                Number("minPwdLength"),
                (Number("pwdProperties") & complexityFlag) != 0,
                Number("pwdHistoryLength"),
                Age("minPwdAge") ?? TimeSpan.Zero,
                Age("maxPwdAge"));
        }, cancellationToken);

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

    private static string ReadDefaultNamingContext()
    {
        using var connection = Open();
        var response = (SearchResponse)connection.SendRequest(new SearchRequest(null, "(objectClass=*)", SearchScope.Base, "defaultNamingContext"));
        return Text(response.Entries[0], "defaultNamingContext") ?? throw new InvalidOperationException("The DC didn't report its naming context.");
    }

    private DirectoryAccount ToAccount(SearchResultEntry entry)
    {
        var sid = new SecurityIdentifier(Bytes(entry, "objectSid") ?? throw new InvalidOperationException("Account has no objectSid."), 0).Value;
        var sam = Text(entry, "sAMAccountName") ?? throw new InvalidOperationException("Account has no sAMAccountName.");
        var flags = int.TryParse(Text(entry, "userAccountControl"), CultureInfo.InvariantCulture, out var value) ? value : 0;
        return new DirectoryAccount(
            sid,
            sam,
            Text(entry, "userPrincipalName") ?? $"{sam}@{_dnsDomain}",
            Text(entry, "displayName") ?? sam,
            entry.DistinguishedName,
            (flags & AccountDisabled) == 0);
    }

    private UserProfile ToProfile(SearchResultEntry entry)
    {
        var account = ToAccount(entry);
        var flags = int.TryParse(Text(entry, "userAccountControl"), CultureInfo.InvariantCulture, out var value) ? value : 0;
        var photo = Bytes(entry, "jpegPhoto") ?? Bytes(entry, "thumbnailPhoto");
        var pwdLastSet = Text(entry, "pwdLastSet");
        var computedExpiry = Text(entry, "msDS-UserPasswordExpiryTimeComputed");
        // pwdLastSet = 0 means "must change at next sign-in"; a computed expiry of Int64.MaxValue means it never expires.
        var mustChange = pwdLastSet == "0";
        var neverExpires = !mustChange && ((flags & DontExpirePassword) != 0 || computedExpiry == long.MaxValue.ToString(CultureInfo.InvariantCulture));
        return new UserProfile(
            account.ToSummary(),
            account.DistinguishedName,
            Text(entry, "givenName"),
            Text(entry, "sn"),
            Text(entry, "initials"),
            Text(entry, "mail"),
            Text(entry, "otherMailbox"),
            Text(entry, "mobile"),
            Text(entry, "title"),
            Text(entry, "department"),
            Text(entry, "company"),
            [.. Texts(entry, "memberOf").Select(DistinguishedNames.FirstValue).Order(StringComparer.OrdinalIgnoreCase)],
            FileTime(pwdLastSet),
            FileTime(computedExpiry),
            neverExpires,
            mustChange,
            photo is null ? null : PhotoData.ToDataUrl(photo));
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

    [LoggerMessage(EventId = 1004, Level = LogLevel.Warning, Message = "Windows refused the sign-in for {Account}: error {Error} ({Reason}).")]
    private static partial void LogLogonRefused(ILogger logger, string account, int error, string reason);

    [LoggerMessage(EventId = 1007, Level = LogLevel.Warning, Message = "Windows refused the password change for {Account}: error {Error} ({Reason}).")]
    private static partial void LogPasswordChangeFailed(ILogger logger, string account, int error, string reason);

    private static partial class NativeMethods
    {
        public const int ErrorAccessDenied = 5;
        public const int ErrorInvalidPassword = 86;
        public const int NerrUserNotFound = 2221;
        public const int NerrPasswordTooShort = 2245;

        [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static partial int NetUserChangePassword(string? domainName, string userName, string oldPassword, string newPassword);

        public const int LogonNetwork = 3;
        public const int ProviderDefault = 0;
        public const int ErrorLogonFailure = 1326;
        public const int ErrorPasswordExpired = 1330;
        public const int ErrorPasswordMustChange = 1907;

        [LibraryImport("advapi32.dll", EntryPoint = "LogonUserW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static partial bool LogonUser(string userName, string domain, string password, int logonType, int logonProvider, out SafeAccessTokenHandle token);
    }
}
