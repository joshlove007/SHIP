using System.Diagnostics.CodeAnalysis;
using System.Text.RegularExpressions;

namespace Ship.Channel;

/// <summary>
/// SHIP release versions (<c>1.2.3</c> or <c>1.2.3-rc.1</c>, the tag without its <c>v</c>) and their SemVer 2.0 order. Shared
/// by the portal (is the broker up to date?) and the broker (is a release newer than the one running?).
/// </summary>
public static partial class ReleaseVersion
{
    /// <summary>The longest version accepted, so a version can always go into a URL or a log line.</summary>
    public const int MaxLength = 64;

    /// <summary>Whether <paramref name="version"/> is a release version: digits only in the core, no build metadata, no <c>v</c>.</summary>
    public static bool IsValid([NotNullWhen(true)] string? version) =>
        version is { Length: > 0 and <= MaxLength } && Pattern().IsMatch(version);

    /// <summary>The version a .NET informational version stands for: "1.2.3+abc123" is 1.2.3. Null when it isn't one.</summary>
    public static string? FromInformational(string? informational)
    {
        var core = informational?.Split('+')[0].Trim();
        return IsValid(core) ? core : null;
    }

    public static bool IsPrerelease(string version) => IsValid(version) && version.Contains('-', StringComparison.Ordinal);

    /// <summary>
    /// The SemVer order of two versions (negative when <paramref name="left"/> is older); false when either isn't a version.
    /// </summary>
    public static bool TryCompare(string? left, string? right, out int order)
    {
        order = 0;
        if (!TryParse(left, out var leftCore, out var leftPrerelease) || !TryParse(right, out var rightCore, out var rightPrerelease))
        {
            return false;
        }

        order = leftCore.CompareTo(rightCore);
        if (order == 0)
        {
            order = ComparePrerelease(leftPrerelease, rightPrerelease);
        }

        order = Math.Sign(order);
        return true;
    }

    private static bool TryParse(string? text, [NotNullWhen(true)] out Version? core, out string[] prerelease)
    {
        prerelease = [];
        core = null;
        if (!IsValid(text))
        {
            return false;
        }

        var dash = text.IndexOf('-', StringComparison.Ordinal);
        if (dash >= 0)
        {
            prerelease = text[(dash + 1)..].Split('.');
        }

        return Version.TryParse(dash >= 0 ? text[..dash] : text, out core);
    }

    /// <summary>
    /// SemVer 2.0 precedence of two prerelease tags: a release (no tag) sorts after its prereleases, identifiers are compared
    /// left to right, numeric ones by value and below alphanumeric ones, others in ASCII order, and a longer tag whose start
    /// is equal sorts after the shorter one (1.2.3-rc.1 &lt; 1.2.3-rc.2 &lt; 1.2.3-rc.10 &lt; 1.2.3).
    /// </summary>
    internal static int ComparePrerelease(string[] left, string[] right)
    {
        if (left.Length == 0 || right.Length == 0)
        {
            return right.Length.CompareTo(left.Length);
        }

        for (var i = 0; i < Math.Min(left.Length, right.Length); i++)
        {
            var leftNumeric = left[i].All(char.IsAsciiDigit);
            var rightNumeric = right[i].All(char.IsAsciiDigit);
            var order = (leftNumeric, rightNumeric) switch
            {
                (true, true) => left[i].TrimStart('0').Length != right[i].TrimStart('0').Length
                    ? left[i].TrimStart('0').Length.CompareTo(right[i].TrimStart('0').Length)
                    : string.CompareOrdinal(left[i].TrimStart('0'), right[i].TrimStart('0')),
                (true, false) => -1,
                (false, true) => 1,
                _ => string.CompareOrdinal(left[i], right[i]),
            };
            if (order != 0)
            {
                return Math.Sign(order);
            }
        }

        return left.Length.CompareTo(right.Length);
    }

    // \z, not $: $ also matches before a final newline.
    [GeneratedRegex(@"\A[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?\z", RegexOptions.CultureInvariant)]
    private static partial Regex Pattern();
}
