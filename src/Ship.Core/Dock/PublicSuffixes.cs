using System.Globalization;

namespace Ship.Core.Dock;

/// <summary>
/// The Public Suffix List (https://publicsuffix.org), ICANN and private sections, from the copy checked into this repo
/// (<c>public_suffix_list.dat</c>, an embedded resource, the same file HomePort uses). Never fetched at run time: an
/// update replaces the file with https://publicsuffix.org/list/public_suffix_list.dat and the hash pinned in the tests. It
/// tells a browser site (home.example.com and ship.example.com) from strangers under a shared name (alice.duckdns.org and
/// bob.duckdns.org).
/// </summary>
public static class PublicSuffixes
{
    public const string ResourceName = "Ship.Core.Dock.public_suffix_list.dat";

    /// <summary>
    /// The date of the upstream commit the checked-in file comes from (publicsuffix/list fb7b2f6c, 2026-12-23). Used when the
    /// file has no <c>// VERSION:</c> line (the GitHub copy doesn't); change it with the file.
    /// </summary>
    public static readonly DateOnly PinnedCommitDate = new(2026, 12, 23);

    /// <summary>From this age on (this day included) admins are told to update SHIP (Dock §13.1).</summary>
    public const int WarnAfterDays = 180;

    /// <summary>Past this age a list counts as not known: nothing is the same site by it and nothing starts ticked (Dock §13.1).</summary>
    public const int OutdatedAfterDays = 365;

    /// <summary>What admins are told once the list is <see cref="WarnAfterDays"/> days old.</summary>
    public const string AgeWarning = "SHIP's public suffix list is over 6 months old; update SHIP.";

    private static readonly Lazy<Rules> Loaded = new(() =>
    {
        using var stream = typeof(PublicSuffixes).Assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException($"The embedded {ResourceName} is missing.");
        using var reader = new StreamReader(stream);
        return Parse(reader.ReadToEnd());
    });

    /// <summary>
    /// The registrable domain (eTLD+1) of a DNS name, lowercase and in punycode, or null when it has none: the name is itself
    /// a public suffix, or isn't a DNS name. A trailing dot is kept, so <c>example.com.</c> and <c>example.com</c> differ, as
    /// browsers keep them apart.
    /// </summary>
    public static string? RegistrableDomainOf(string host) => Loaded.Value.RegistrableDomainOf(host);

    /// <summary>The checked-in list's rules, whatever their age.</summary>
    public static Rules List => Loaded.Value;

    /// <summary>The checked-in list's rules, or null once they're past <see cref="OutdatedAfterDays"/> and count as not known.</summary>
    public static Rules? Usable(TimeProvider time) => Loaded.Value.AgeOn(time) == ListAge.Outdated ? null : Loaded.Value;

    /// <summary>How old the checked-in list is today.</summary>
    public static ListAge Age(TimeProvider time) => Loaded.Value.AgeOn(time);

    /// <summary>Reads the list's text (exposed for tests).</summary>
    public static Rules Parse(string list)
    {
        ArgumentNullException.ThrowIfNull(list);
        var rules = new Rules();
        foreach (var raw in list.Split('\n'))
        {
            // Each rule is the first word of its line; comments start with //.
            var line = raw.Trim();
            // The upstream file's "// VERSION: 2026-12-23_14-21-45_UTC" line dates it.
            const string VersionLine = "// VERSION:";
            if (line.StartsWith(VersionLine, StringComparison.Ordinal) && line[VersionLine.Length..].Trim() is { Length: >= 10 } stamp &&
                DateOnly.TryParseExact(stamp[..10], "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var version))
            {
                rules.Version = version;
            }

            if (line.Length == 0 || line.StartsWith("//", StringComparison.Ordinal))
            {
                continue;
            }

            var rule = line.Split([' ', '\t'], 2)[0];
            if (rule.StartsWith('!'))
            {
                if (Ascii(rule[1..]) is { } exception)
                {
                    rules.Exceptions.Add(exception);
                }
            }
            else if (rule.StartsWith("*.", StringComparison.Ordinal))
            {
                if (Ascii(rule[2..]) is { } parent)
                {
                    rules.Wildcards.Add(parent);
                }
            }
            else if (Ascii(rule) is { } suffix)
            {
                rules.Suffixes.Add(suffix);
            }
        }

        return rules;
    }

    private static readonly IdnMapping Idn = new();

    // The list has internationalized rules in Unicode; hosts come in punycode.
    private static string? Ascii(string name)
    {
        try
        {
            return Idn.GetAscii(name).ToLowerInvariant();
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    /// <summary>The rules of one copy of the list.</summary>
    public sealed class Rules
    {
        public HashSet<string> Suffixes { get; } = new(StringComparer.Ordinal);

        public HashSet<string> Wildcards { get; } = new(StringComparer.Ordinal);

        public HashSet<string> Exceptions { get; } = new(StringComparer.Ordinal);

        /// <summary>The date on the file's VERSION line, or null when it has none.</summary>
        public DateOnly? Version { get; internal set; }

        /// <summary>The list's date: its VERSION line, else <see cref="PinnedCommitDate"/>.</summary>
        public DateOnly Date => Version ?? PinnedCommitDate;

        /// <summary>How old the list is on the clock's UTC date.</summary>
        public ListAge AgeOn(TimeProvider time)
        {
            ArgumentNullException.ThrowIfNull(time);
            var days = DateOnly.FromDateTime(time.GetUtcNow().UtcDateTime).DayNumber - Date.DayNumber;
            return days > OutdatedAfterDays ? ListAge.Outdated : days >= WarnAfterDays ? ListAge.Old : ListAge.Current;
        }

        /// <summary>The list's algorithm: the longest matching rule wins, an exception beats it, and "*" is the default.</summary>
        public string? RegistrableDomainOf(string host)
        {
            ArgumentNullException.ThrowIfNull(host);
            var dot = host.EndsWith('.') ? "." : string.Empty;
            var name = dot.Length == 0 ? host : host[..^1];
            if (name.Length == 0 || name.StartsWith('.') || name.Contains("..", StringComparison.Ordinal) ||
                Ascii(name) is not { } ascii || Uri.CheckHostName(ascii) != UriHostNameType.Dns)
            {
                return null;
            }

            var labels = ascii.Split('.');
            var suffixLength = 1;
            for (var take = labels.Length; take >= 1; take--)
            {
                var candidate = string.Join('.', labels[^take..]);
                if (Exceptions.Contains(candidate))
                {
                    suffixLength = take - 1;
                    break;
                }

                if (Suffixes.Contains(candidate) || (take > 1 && Wildcards.Contains(string.Join('.', labels[^(take - 1)..]))))
                {
                    suffixLength = take;
                    break;
                }
            }

            return labels.Length > suffixLength ? string.Join('.', labels[^(suffixLength + 1)..]) + dot : null;
        }
    }
}

/// <summary>How old SHIP's public suffix list is (Dock §13.1).</summary>
public enum ListAge
{
    /// <summary>Less than <see cref="PublicSuffixes.WarnAfterDays"/> days old.</summary>
    Current,

    /// <summary>Still used, but admins are told to update SHIP.</summary>
    Old,

    /// <summary>Past <see cref="PublicSuffixes.OutdatedAfterDays"/> days: counts as not known.</summary>
    Outdated,
}
