using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLockout;

/// <summary>How a failed sign-in reached the DC.</summary>
public enum LockoutMethod
{
    Lockout,
    Kerberos,
    Ntlm,
    Logon,
}

/// <summary>One failed sign-in or lockout, as SHIP reads it.</summary>
/// <param name="LogonType">For 4625, the logon type (3 network, 10 Remote Desktop, ...).</param>
public sealed record LockoutAttempt(
    DateTimeOffset Time,
    AdminLockoutEventKind Kind,
    LockoutMethod Method,
    string Source,
    AdminLockoutSourceKind SourceKind,
    string DomainController,
    string Detail,
    int? LogonType = null);

/// <summary>
/// What the four Security log events say, and where they came from, grouped by computer or address with a plain guess at what
/// it is. Names and addresses in the events come from the clients (a workstation's name in NTLM is whatever it says), so they
/// are only shown, trimmed and cut to <see cref="MaxSourceLength"/>, never acted on.
/// </summary>
public static partial class LockoutSources
{
    /// <summary>The most sources a report lists.</summary>
    public const int MaxSources = 50;

    /// <summary>The most events listed for each source.</summary>
    public const int RecentPerSource = 20;

    public const int MaxSourceLength = 64;

    public const string UnknownSource = "Unknown";

    private const uint KerberosRevoked = 0x12;
    private const uint KerberosPasswordExpired = 0x17;
    private const uint KerberosWrongPassword = 0x18;
    private const uint WrongPassword = 0xC000006A;
    private const uint AccountLockedOut = 0xC0000234;
    private const uint AccountDisabled = 0xC0000072;
    private const uint PasswordExpired = 0xC0000071;
    private const uint OutsideHours = 0xC000006F;
    private const uint WrongWorkstation = 0xC0000070;
    private const uint AccountExpired = 0xC0000193;
    private const uint MustChangePassword = 0xC0000224;
    private const uint NoSuchUser = 0xC0000064;

    /// <summary>
    /// What one event says, or null when it isn't a failure or lockout SHIP shows (4776 also records successful NTLM checks).
    /// <paramref name="domainController"/> is the DC whose log it's from.
    /// </summary>
    public static LockoutAttempt? Classify(SecurityEvent item, string domainController)
    {
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(domainController);
        switch (item.Id)
        {
            case LockoutQuery.LockedOut:
            {
                // 4740 keeps the caller computer's name in TargetDomainName.
                var (source, kind) = Computer(LockoutQuery.Value(item, "TargetDomainName"), domainController);
                return new LockoutAttempt(item.Time, AdminLockoutEventKind.LockedOut, LockoutMethod.Lockout, source, kind, domainController, "Locked out");
            }

            case LockoutQuery.KerberosPreAuthFailed:
            {
                var code = Code(LockoutQuery.Value(item, "Status"));
                var (eventKind, detail) = code switch
                {
                    KerberosWrongPassword => (AdminLockoutEventKind.WrongPassword, "Kerberos pre-authentication: wrong password"),
                    KerberosRevoked => (AdminLockoutEventKind.WhileLocked, "Kerberos: tried while locked out or disabled"),
                    KerberosPasswordExpired => (AdminLockoutEventKind.OtherFailure, "Kerberos: the password has expired"),
                    _ => (AdminLockoutEventKind.OtherFailure, $"Kerberos pre-authentication failed ({Hex(code)})"),
                };
                var (source, kind) = Address(LockoutQuery.Value(item, "IpAddress"), domainController);
                return new LockoutAttempt(item.Time, eventKind, LockoutMethod.Kerberos, source, kind, domainController, detail);
            }

            case LockoutQuery.NtlmValidated:
            {
                var code = Code(LockoutQuery.Value(item, "Status"));
                if (code == 0)
                {
                    return null;
                }

                var (eventKind, reason) = Failure(code, null);
                var (source, kind) = Computer(LockoutQuery.Value(item, "Workstation"), domainController);
                return new LockoutAttempt(item.Time, eventKind, LockoutMethod.Ntlm, source, kind, domainController, $"NTLM: {reason}");
            }

            case LockoutQuery.LogonFailed:
            {
                var (eventKind, reason) = Failure(Code(LockoutQuery.Value(item, "Status")), Code(LockoutQuery.Value(item, "SubStatus")));
                var logonType = int.TryParse(LockoutQuery.Value(item, "LogonType"), NumberStyles.None, CultureInfo.InvariantCulture, out var type) ? type : (int?)null;
                var (source, kind) = LockoutQuery.Value(item, "WorkstationName") is { } workstation
                    ? Computer(workstation, domainController)
                    : Address(LockoutQuery.Value(item, "IpAddress"), domainController);
                return new LockoutAttempt(item.Time, eventKind, LockoutMethod.Logon, source, kind, domainController, $"{LogonTypeName(logonType)} sign-in: {reason}", logonType);
            }

            default:
                return null;
        }
    }

    /// <summary>
    /// The attempts by source (a computer's name or an address, in any case), those with lockouts and the most wrong passwords
    /// first, at most <see cref="MaxSources"/> of them, each with its newest <see cref="RecentPerSource"/> events. Also says how
    /// many more sources there were.
    /// </summary>
    public static (IReadOnlyList<AdminLockoutSource> Sources, int More) Group(IEnumerable<LockoutAttempt> attempts, IReadOnlyCollection<string> domainControllers)
    {
        ArgumentNullException.ThrowIfNull(attempts);
        ArgumentNullException.ThrowIfNull(domainControllers);
        var groups = attempts
            .GroupBy(attempt => (attempt.SourceKind, Key: attempt.Source.ToUpperInvariant()))
            .Select(group =>
            {
                var items = group.OrderByDescending(attempt => attempt.Time).ToList();
                return new AdminLockoutSource(
                    items[0].Source,
                    group.Key.SourceKind,
                    items.Count(attempt => attempt.Kind == AdminLockoutEventKind.LockedOut),
                    items.Count(attempt => attempt.Kind == AdminLockoutEventKind.WrongPassword),
                    items.Count(attempt => attempt.Kind == AdminLockoutEventKind.WhileLocked),
                    items.Count(attempt => attempt.Kind == AdminLockoutEventKind.OtherFailure),
                    items[^1].Time,
                    items[0].Time,
                    [.. items.Select(attempt => attempt.DomainController).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase)],
                    Hint(items[0].Source, group.Key.SourceKind, items, domainControllers),
                    [.. items.Take(RecentPerSource).Select(attempt => new AdminLockoutEvent(attempt.Time, attempt.Kind, attempt.DomainController, attempt.Detail))]);
            })
            .OrderByDescending(source => source.Lockouts)
            .ThenByDescending(source => source.WrongPasswords)
            .ThenByDescending(source => source.LastSeen)
            .ThenBy(source => source.Source, StringComparer.OrdinalIgnoreCase)
            .ToList();
        return (groups.Take(MaxSources).ToList(), Math.Max(0, groups.Count - MaxSources));
    }

    /// <summary>A plain guess at what keeps failing from <paramref name="source"/>.</summary>
    public static string Hint(string source, AdminLockoutSourceKind kind, IReadOnlyCollection<LockoutAttempt> attempts, IReadOnlyCollection<string> domainControllers)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(attempts);
        ArgumentNullException.ThrowIfNull(domainControllers);
        if (kind == AdminLockoutSourceKind.Unknown)
        {
            return "Windows didn't record where these came from. Searching every domain controller may tell more.";
        }

        if (kind == AdminLockoutSourceKind.Computer && IsDomainController(source, domainControllers))
        {
            return $"Counted on {source} itself, so something there checks the password for the user: often mail (Exchange or IIS), Wi-Fi or VPN (NPS/RADIUS), or an app that signs in over LDAP. Its own logs say which.";
        }

        if (kind == AdminLockoutSourceKind.Computer && MobileName().IsMatch(source))
        {
            return $"Probably an old saved password on {source} (a phone or tablet): its mail, Wi-Fi or VPN settings.";
        }

        var failures = attempts.Where(attempt => attempt.Kind != AdminLockoutEventKind.LockedOut).ToList();
        if (failures.Count == 0)
        {
            return $"The account was locked out after wrong passwords from {source}. Search every domain controller to see the failed sign-ins themselves.";
        }

        if (failures.All(attempt => attempt.Kind == AdminLockoutEventKind.WhileLocked))
        {
            return $"{source} kept trying while the account was locked, so something there still has an old password.";
        }

        var logonType = failures.Where(attempt => attempt.LogonType is not null).GroupBy(attempt => attempt.LogonType!.Value)
            .OrderByDescending(group => group.Count()).Select(group => (int?)group.Key).FirstOrDefault();
        var method = failures.GroupBy(attempt => attempt.Method).OrderByDescending(group => group.Count()).First().Key;
        return method == LockoutMethod.Logon && logonType is { } type ? type switch
            {
                2 or 11 => $"Someone typing an old password at {source}, or a screen left signed in there.",
                3 => $"A mapped drive, a shared folder or an app on {source} with an old saved password.",
                4 => $"A scheduled task on {source} that runs as this account with an old password.",
                5 => $"A Windows service on {source} that runs as this account with an old password.",
                7 => $"Unlocking {source}'s locked screen with an old password.",
                8 => $"An app or website on {source} that checks the password itself, such as IIS basic sign-in or an LDAP app.",
                10 => $"A Remote Desktop connection to or from {source}, or a saved Remote Desktop password.",
                _ => $"Something on {source} keeps signing in with an old password.",
            }
            : method switch
            {
                LockoutMethod.Kerberos => $"Something on {source} keeps trying an old password with Kerberos: a mapped drive, a scheduled task, a service, or a Remote Desktop session still signed in there.",
                LockoutMethod.Ntlm => $"Something on {source} signs in with an old saved password over NTLM: Windows Credential Manager, a mapped drive or an app; on a phone or tablet, its mail or Wi-Fi settings.",
                _ => $"Something on {source} keeps signing in with an old password.",
            };
    }

    private static (AdminLockoutEventKind Kind, string Reason) Failure(uint status, uint? subStatus)
    {
        if (status is AccountLockedOut or AccountDisabled || subStatus is AccountLockedOut or AccountDisabled)
        {
            return (AdminLockoutEventKind.WhileLocked, "tried while locked out or disabled");
        }

        if (status == WrongPassword || subStatus == WrongPassword)
        {
            return (AdminLockoutEventKind.WrongPassword, "wrong password");
        }

        var code = subStatus is > 0 ? subStatus.Value : status;
        return (AdminLockoutEventKind.OtherFailure, code switch
        {
            PasswordExpired => "the password has expired",
            OutsideHours => "outside the hours it may sign in",
            WrongWorkstation => "from a computer it may not use",
            AccountExpired => "the account has expired",
            MustChangePassword => "the password must be changed first",
            NoSuchUser => "no such user",
            _ => $"failed ({Hex(code)})",
        });
    }

    private static string LogonTypeName(int? logonType) => logonType switch
    {
        2 => "Interactive",
        3 => "Network",
        4 => "Scheduled task",
        5 => "Service",
        7 => "Unlock",
        8 => "Clear text network",
        9 => "New credentials",
        10 => "Remote Desktop",
        11 => "Cached",
        _ => "Windows",
    };

    /// <summary>A status code as hex (0x18, 0xC000006A) or decimal text; 0 when it isn't one.</summary>
    internal static uint Code(string? text)
    {
        if (text is null)
        {
            return 0;
        }

        return text.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            ? uint.TryParse(text.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var hex) ? hex : 0
            : uint.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var number) ? number : 0;
    }

    private static string Hex(uint code) => string.Create(CultureInfo.InvariantCulture, $"0x{code:X}");

    /// <summary>A computer's name as shown: without leading backslashes, in upper case, cut short. The DC itself when it's a loopback address.</summary>
    private static (string Source, AdminLockoutSourceKind Kind) Computer(string? name, string domainController)
    {
        var cleaned = Clean(name?.TrimStart('\\'));
        return cleaned is null ? (UnknownSource, AdminLockoutSourceKind.Unknown)
            : IPAddress.TryParse(cleaned, out _) ? Address(cleaned, domainController)
            : (cleaned.ToUpperInvariant(), AdminLockoutSourceKind.Computer);
    }

    /// <summary>An address as shown: IPv4 in IPv6 (::ffff:192.0.2.1) as IPv4, and the DC itself for a loopback address.</summary>
    private static (string Source, AdminLockoutSourceKind Kind) Address(string? text, string domainController)
    {
        if (Clean(text) is not { } cleaned || !IPAddress.TryParse(cleaned, out var address))
        {
            return (UnknownSource, AdminLockoutSourceKind.Unknown);
        }

        if (IPAddress.IsLoopback(address))
        {
            return (domainController.ToUpperInvariant(), AdminLockoutSourceKind.Computer);
        }

        return ((address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString(), AdminLockoutSourceKind.Address);
    }

    private static string? Clean(string? text)
    {
        var cleaned = new string((text ?? string.Empty).Where(character => !char.IsControl(character)).ToArray()).Trim();
        return cleaned.Length == 0 || cleaned == "-" ? null : cleaned.Length > MaxSourceLength ? cleaned[..MaxSourceLength] : cleaned;
    }

    private static bool IsDomainController(string source, IReadOnlyCollection<string> domainControllers) =>
        domainControllers.Any(name => string.Equals(name, source, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(name.Split('.')[0], source.Split('.')[0], StringComparison.OrdinalIgnoreCase));

    [GeneratedRegex(@"iphone|ipad|android|phone|galaxy|pixel|mobile|tablet|^sm-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MobileName();
}
