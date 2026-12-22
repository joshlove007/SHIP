using System.Globalization;
using System.Security;
using System.Text.RegularExpressions;

namespace Ship.Broker.Core.AdminLockout;

/// <summary>
/// The Security log query of a lockout search, and which of the events it returns are really about the user. The query
/// asks only for the four event IDs, the time range and the user's names (and SID, where the event has one), so the DC
/// filters before anything is read. Names go in as XPath string literals in whichever quote they don't contain, and the
/// whole XPath is escaped for the XML query around it; a name that can't be written that way is left out.
/// </summary>
public static partial class LockoutQuery
{
    /// <summary>A user account was locked out (with the caller computer's name).</summary>
    public const int LockedOut = 4740;

    /// <summary>Kerberos pre-authentication failed (with the client's IP address).</summary>
    public const int KerberosPreAuthFailed = 4771;

    /// <summary>The DC checked an NTLM sign-in (with the workstation's name); only failures count.</summary>
    public const int NtlmValidated = 4776;

    /// <summary>A sign-in failed (with the logon type, workstation and address).</summary>
    public const int LogonFailed = 4625;

    public static IReadOnlyList<int> EventIds { get; } = [LockedOut, KerberosPreAuthFailed, NtlmValidated, LogonFailed];

    /// <summary>Longer names aren't account names; they're left out of the query.</summary>
    public const int MaxNameLength = 256;

    /// <summary>
    /// The names the events may carry for the user. The query compares them as they are (the Security log doesn't ignore case),
    /// so the usual spellings are asked for: the username and sign-in name as stored, and in lower and upper case. Names it can't
    /// carry (control characters, both kinds of quote, too long) are left out.
    /// </summary>
    public static IReadOnlyList<string> Names(string samAccountName, string? userPrincipalName)
    {
        ArgumentNullException.ThrowIfNull(samAccountName);
        var candidates = new List<string>
        {
            samAccountName,
            samAccountName.ToLowerInvariant(),
            samAccountName.ToUpperInvariant(),
        };
        if (!string.IsNullOrWhiteSpace(userPrincipalName))
        {
            candidates.Add(userPrincipalName);
            candidates.Add(userPrincipalName.ToLowerInvariant());
            candidates.Add(userPrincipalName.ToUpperInvariant());
        }

        return [.. candidates.Select(name => name.Trim()).Where(name => name.Length > 0 && Literal(name) is not null).Distinct(StringComparer.Ordinal)];
    }

    /// <summary>
    /// <paramref name="value"/> as an XPath string literal: in single quotes, or double quotes when it has a single quote.
    /// XPath has no escape inside a literal, so null when it has both (or characters an event can't hold).
    /// </summary>
    public static string? Literal(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length > MaxNameLength || value.Any(char.IsControl))
        {
            return null;
        }

        return !value.Contains('\'', StringComparison.Ordinal) ? $"'{value}'"
            : !value.Contains('"', StringComparison.Ordinal) ? $"\"{value}\""
            : null;
    }

    /// <summary>
    /// The XPath: the four event IDs of the last <paramref name="lookBack"/>, whose TargetUserName is one of
    /// <paramref name="names"/> or whose TargetSid (4740 and 4771) or TargetUserSid (4625) is <paramref name="sid"/>. A SID
    /// that isn't a domain account's is left out. Every condition is in the XPath, so the event log service filters and only
    /// matching events come back. The time is relative (<c>timediff</c>, against the DC's own clock), with
    /// <see cref="ClockSlack"/> more so a DC whose clock is ahead doesn't miss the oldest events; the caller drops events
    /// older than the search's start.
    /// </summary>
    public static string XPath(IReadOnlyList<string> names, string? sid, TimeSpan lookBack)
    {
        ArgumentNullException.ThrowIfNull(names);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(lookBack, TimeSpan.Zero);
        var terms = names.Select(Literal).OfType<string>().Select(literal => $"Data[@Name='TargetUserName']={literal}").ToList();
        if (sid is not null && DomainSid().IsMatch(sid))
        {
            var upper = sid.ToUpperInvariant();
            terms.Add($"Data[@Name='TargetSid']='{upper}'");
            terms.Add($"Data[@Name='TargetUserSid']='{upper}'");
        }

        if (terms.Count == 0)
        {
            throw new ArgumentException("There's no name or SID to look for.", nameof(names));
        }

        var ids = string.Join(" or ", EventIds.Select(id => string.Create(CultureInfo.InvariantCulture, $"EventID={id}")));
        var window = (long)Math.Ceiling((lookBack + ClockSlack).TotalMilliseconds);
        return string.Create(CultureInfo.InvariantCulture, $"*[System[({ids}) and TimeCreated[timediff(@SystemTime) <= {window}]]] and *[EventData[{string.Join(" or ", terms)}]]");
    }

    /// <summary>How far a DC's clock may be ahead of the broker's (Kerberos allows five minutes).</summary>
    public static readonly TimeSpan ClockSlack = TimeSpan.FromMinutes(5);

    /// <summary>The structured query the event log takes: the XPath on the Security log, escaped for XML.</summary>
    public static string Structured(string xpath)
    {
        ArgumentNullException.ThrowIfNull(xpath);
        return $"<QueryList><Query Id=\"0\" Path=\"Security\"><Select Path=\"Security\">{SecurityElement.Escape(xpath)}</Select></Query></QueryList>";
    }

    /// <summary>
    /// Whether an event the query returned is about the user: a SID it carries (TargetSid, or TargetUserSid of 4625) must be
    /// the user's when it's a domain account's, and otherwise its TargetUserName must be the username or sign-in name (in any
    /// case). Anything else, such as another domain's account of the same name, is left out.
    /// </summary>
    public static bool IsAbout(SecurityEvent item, string samAccountName, string? userPrincipalName, string sid)
    {
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(samAccountName);
        ArgumentNullException.ThrowIfNull(sid);
        var eventSid = item.Id == LogonFailed ? Value(item, "TargetUserSid") : Value(item, "TargetSid");
        if (eventSid is not null && eventSid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase))
        {
            return string.Equals(eventSid, sid, StringComparison.OrdinalIgnoreCase);
        }

        return Value(item, "TargetUserName") is { } name &&
            (string.Equals(name, samAccountName, StringComparison.OrdinalIgnoreCase) ||
             (!string.IsNullOrEmpty(userPrincipalName) && string.Equals(name, userPrincipalName, StringComparison.OrdinalIgnoreCase)));
    }

    /// <summary>A value of the event, trimmed; null when it's missing, empty or "-" (what Windows writes for nothing).</summary>
    internal static string? Value(SecurityEvent item, string name) =>
        item.Data.TryGetValue(name, out var value) && value?.Trim() is { Length: > 0 } trimmed && trimmed != "-" ? trimmed : null;

    [GeneratedRegex(@"\A[sS]-1-5-21(-[0-9]{1,10}){4}\z", RegexOptions.CultureInvariant)]
    private static partial Regex DomainSid();
}
