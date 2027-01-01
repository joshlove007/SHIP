using System.Text.RegularExpressions;
using Ship.Channel;
using Ship.Portal.Components.Layout;
using Ship.Portal.History;

namespace Ship.Portal.Components.Admin;

/// <summary>
/// The Overview's "Recent changes" as news: one short sentence per change a person made, without the key IDs, lists of
/// values and other details the event log keeps (Activity shows the whole entry).
/// </summary>
internal static partial class OverviewChanges
{
    // The Settings events (8000-8999) that are a change an admin made (or tried to, for the signing key). The rest of that range is what SHIP did by itself
    // (signing an ID token at each sign-in, an app reading the feed, a key made at start), a refusal, or a read.
    private static readonly HashSet<int> SettingsChanges =
        [8001, 8010, 8013, 8020, 8021, 8022, 8026, 8027, 8031, 8032, 8033, 8034, 8035, 8036, 8050, 8401, 8402, 8407, 8410, 8411, 8412, 8413, 8415, 8451];

    /// <summary>Longer than this and it's cut at a word, with an ellipsis.</summary>
    internal const int MaxLength = 140;

    /// <summary>The sentence for <paramref name="entry"/>, or null when it isn't news for the Overview.</summary>
    public static string? Headline(AdminActivityEvent entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (entry.EventId is >= 8000 and <= 8999 && !SettingsChanges.Contains(entry.EventId))
        {
            return null;
        }

        var text = ActivityText.Plain(entry.Message).Trim();
        // Key IDs, thumbprints and the like (24 or more letters and digits in a row, some of them digits) mean nothing to a person.
        text = Spaces().Replace(KeyIdPhrase().Replace(LongToken().Replace(text, string.Empty), string.Empty), " ").Replace(" ,", ",", StringComparison.Ordinal).Trim();
        var sentence = entry.EventId switch
        {
            8001 when SettingsChanged().Match(text) is { Success: true } match =>
                $"{match.Groups["admin"].Value} changed the {SectionTitle(match.Groups["section"].Value)} settings.",
            8021 when Paired().Match(text) is { Success: true } match =>
                $"{match.Groups["admin"].Value} paired {Either(match.Groups["name"].Value, match.Groups["origin"].Value)} as a home portal.",
            8401 => $"{entry.Actor} announced the next signing key for apps.",
            8402 => $"{entry.Actor} switched to the next signing key for apps.",
            _ => FirstClause(text),
        };
        return Shorten(sentence);
    }

    // Sections the palette doesn't list by name.
    private static string SectionTitle(string key) => key switch
    {
        "OidcClients" => "Apps (sign in with SHIP)",
        "Passkeys" => "Passkeys",
        _ => PaletteCatalog.SettingsTitleOf(key),
    };

    // What comes before the details: "X changed the app Y: redirect URIs ..." is "X changed the app Y.", and asides in
    // brackets go too.
    private static string FirstClause(string text)
    {
        var colon = text.IndexOf(": ", StringComparison.Ordinal);
        var head = Aside().Replace(colon > 0 ? text[..colon] : text, string.Empty);
        // A clause of a word or two ("Admin x: ...") says too little on its own.
        if (head.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length < 3)
        {
            head = text;
        }

        head = head.TrimEnd(' ', '.', ',', ';');
        return head.Length == 0 ? text : head + ".";
    }

    private static string Either(string name, string origin) => name.Trim().Length > 0 ? name.Trim() : origin;

    // Anything that is still long (a value nobody needs on the Overview) is cut at a word.
    private static string Shorten(string text)
    {
        if (text.Length <= MaxLength)
        {
            return text;
        }

        var cut = text.LastIndexOf(' ', MaxLength - 1);
        return text[..(cut > MaxLength / 2 ? cut : MaxLength - 1)].TrimEnd(' ', ',', ';', ':') + "…";
    }

    [GeneratedRegex(@"(?<=^|[\s(])(?=[A-Za-z_\-+/=]*\d)[A-Za-z0-9_\-+/=]{24,}(?=$|[\s,;:)]|\.(?:\s|$))", RegexOptions.CultureInvariant)]
    private static partial Regex LongToken();

    // What's left of ", key ID 1a2b..." once the ID itself is gone.
    [GeneratedRegex(@"(?:, key ID| with the key| by key ID)\s*(?=[,.;()]|$)", RegexOptions.CultureInvariant)]
    private static partial Regex KeyIdPhrase();

    [GeneratedRegex(@"\s*\([^()]*\)", RegexOptions.CultureInvariant)]
    private static partial Regex Aside();

    [GeneratedRegex(@"\s{2,}", RegexOptions.CultureInvariant)]
    private static partial Regex Spaces();

    [GeneratedRegex(@"^Settings changed by (?<admin>.+?) in (?<section>[^:]+?):", RegexOptions.CultureInvariant)]
    private static partial Regex SettingsChanged();

    [GeneratedRegex(@"^(?<admin>\S+) paired (?<origin>\S+) \((?<name>[^)]*)\) as a Dock host", RegexOptions.CultureInvariant)]
    private static partial Regex Paired();
}
