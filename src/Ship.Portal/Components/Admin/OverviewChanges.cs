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
    // The Settings events (8000-8999) that are a change an admin made. The rest of that range is what SHIP did by itself
    // (signing an ID token at each sign-in, an app reading the feed, a key made at start), a refusal, or a read.
    private static readonly HashSet<int> SettingsChanges =
        [8001, 8010, 8020, 8021, 8022, 8026, 8027, 8031, 8032, 8033, 8034, 8035, 8036, 8050, 8401, 8402, 8410, 8411, 8412, 8413, 8415, 8451];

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

        // Passkey events are a person adding, using or removing their own passkey; only an admin's or the helpdesk's
        // removal of someone else's passkeys is a change for the Overview.
        // Bulk and import summaries and a bulk preview: the rows that changed are their own events (7361, 7683).
        if (entry.EventId is >= 7800 and <= 7811 and not (7804 or 7805) or 7360 or 7364 or 7685)
        {
            return null;
        }

        var plain = ActivityText.Plain(entry.Message).Trim();
        // Offboarding is logged at the end of every run, even one where no step was done: that one changed nothing.
        if (entry.EventId == 7020 && NothingOffboarded().IsMatch(plain))
        {
            return null;
        }

        // An import row that was already that way changed nothing.
        if (entry.EventId == 7683 && ImportRowUnchanged().IsMatch(plain))
        {
            return null;
        }

        // Key IDs, thumbprints and the like (24 or more letters and digits in a row, some of them digits, or 40 or more of
        // any) mean nothing to a person.
        var text = Spaces().Replace(KeyIdPhrase().Replace(LongToken().Replace(plain, string.Empty), string.Empty), " ").Replace(" ,", ",", StringComparison.Ordinal).Trim();
        // The events that name an app or a portal are read whole, as their own sentence: a name may hold a colon or brackets,
        // and an app's client ID is how it's known when it has no name.
        var sentence = entry.EventId switch
        {
            8001 when SettingsChanged().Match(text) is { Success: true } match =>
                $"{match.Groups["admin"].Value} changed the {SectionTitle(match.Groups["section"].Value)} settings.",
            8021 when Paired().Match(plain) is { Success: true } match =>
                $"{match.Groups["admin"].Value} paired {Either(match.Groups["name"].Value, match.Groups["origin"].Value)} as a home portal.",
            8410 when AppRegistered().Match(plain) is { Success: true } match =>
                $"{match.Groups["admin"].Value} registered the app {Either(match.Groups["name"].Value, match.Groups["client"].Value)}.",
            8411 when AppChanged().Match(plain) is { Success: true } match =>
                $"{match.Groups["admin"].Value} changed the app {match.Groups["client"].Value}.",
            8412 when AppRemoved().Match(plain) is { Success: true } match =>
                $"{match.Groups["admin"].Value} removed the app {Either(match.Groups["name"].Value, match.Groups["client"].Value)}.",
            8413 when AppSecret().Match(plain) is { Success: true } match =>
                $"{match.Groups["admin"].Value} made a new client secret for the app {match.Groups["client"].Value}.",
            8451 when FeedSwitched().Match(plain) is { Success: true } match =>
                $"{match.Groups["admin"].Value} turned the directory feed {match.Groups["state"].Value} for {Either(match.Groups["name"].Value, match.Groups["client"].Value)}.",
            7004 or 7204 or 7402 or 7453 or 7571 when WhoFirst(text, entry.Actor) is { } who && Verb(who.Tail, [PartlyAppliedVerb]) is { } cut =>
                $"{who.Head}: {WithoutAsides(who.Tail[..cut.At])}, only partly done.",
            7683 when WhoFirst(text, entry.Actor) is { } who && ImportRow().Match(who.Tail) is { Success: true } match =>
                $"{who.Head}: import row {match.Groups["line"].Value}, {match.Groups["target"].Value.Trim()}: {match.Groups["state"].Value}.",
            8401 => $"{entry.Actor} announced the next signing key for apps.",
            8402 => $"{entry.Actor} switched to the next signing key for apps.",
            _ => FirstClause(text, entry.Actor),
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
    private static string FirstClause(string text, string? actor)
    {
        // "Admin josh: reset password for ann (guid, DN) succeeded: details" names who first: the clause is what follows, up
        // to its verb ("succeeded"), or else up to a ": " or "; " after the target's aside. A name may hold spaces, colons
        // and semicolons ("Sales: West"), so a break before the aside isn't one. With no aside left (a bare ID is taken out
        // before this), the details are what follows the last break: the name comes first.
        if (WhoFirst(text, actor) is { } who)
        {
            var rest = who.Tail;
            var end = Verb(rest, Verbs) is { } cut ? cut.At + (cut.Verb == PartlyAppliedVerb ? 0 : cut.Verb.Length)
                : AfterAside(rest) is var aside and > 0 ? (OutsideBrackets(rest[aside..], ":;") is var mark and >= 0 ? aside + mark : rest.Length)
                : LastBreak(rest) is var last and > 0 ? last
                : rest.Length;
            var clause = WithoutAsides(rest[..end]).TrimEnd(' ', '.', ',', ';');
            if (clause.Length > 0)
            {
                return $"{who.Head}: {clause}.";
            }
        }

        var colon = ColonOutsideBrackets(text);
        var head = WithoutAsides(colon > 0 ? text[..colon] : text);
        // A clause of a word or two ("Admin x: ...") says too little on its own.
        if (head.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length < 3)
        {
            head = text;
        }

        head = head.TrimEnd(' ', '.', ',', ';');
        return head.Length == 0 ? text : head + ".";
    }

    // The first ": " that isn't inside brackets (a name such as "HomePort: family" keeps its colon), or -1.
    private static int ColonOutsideBrackets(string text) => OutsideBrackets(text, ":");

    private const string PartlyAppliedVerb = " only partly applied";
    private static readonly string[] Verbs = [" succeeded", " refused", " failed", PartlyAppliedVerb];

    // "Admin {actor}: " or "Helpdesk {actor}: " at the start, matched by the actor's own name (it may hold spaces).
    private static (string Head, string Tail)? WhoFirst(string text, string? actor)
    {
        if (string.IsNullOrWhiteSpace(actor))
        {
            return null;
        }

        foreach (var role in (ReadOnlySpan<string>)["Admin", "Helpdesk"])
        {
            var head = $"{role} {actor}";
            if (text.StartsWith(head + ": ", StringComparison.OrdinalIgnoreCase))
            {
                return (text[..head.Length], text[(head.Length + 2)..]);
            }
        }

        return null;
    }

    // The outcome, where the event text puts it: the first of <paramref name="verbs"/> (lowercase, matched as written)
    // outside brackets that ends the sentence or comes before the details (".", ":", ";" or the end), and where it starts.
    // A name may hold the same word ("Jobs failed Team", "Refused: West"), so when the target has an aside in brackets the
    // outcome is looked for after it; an aside that's only in the details has none after it, and then it's from the start.
    private static (int At, string Verb)? Verb(string rest, string[] verbs)
    {
        var aside = AfterAside(rest);
        return (aside > 0 ? VerbFrom(rest, aside, verbs) : null) ?? VerbFrom(rest, 0, verbs);
    }

    private static (int At, string Verb)? VerbFrom(string rest, int start, string[] verbs)
    {
        (int At, string Verb)? first = null;
        foreach (var verb in verbs)
        {
            for (var at = rest.IndexOf(verb, start, StringComparison.Ordinal); at >= 0; at = rest.IndexOf(verb, at + 1, StringComparison.Ordinal))
            {
                var after = at + verb.Length;
                if ((after == rest.Length || rest[after] is '.' or ':' or ';') && Depth(rest, at) == 0)
                {
                    if (first is null || at < first.Value.At)
                    {
                        first = (at, verb);
                    }

                    break;
                }
            }
        }

        return first;
    }

    // The last ": " or "; " outside brackets, or -1.
    private static int LastBreak(string text)
    {
        var last = -1;
        for (var at = OutsideBrackets(text, ":;"); at >= 0; at = OutsideBrackets(text[(last + 1)..], ":;") is var next and >= 0 ? last + 1 + next : -1)
        {
            last = at;
        }

        return last;
    }

    // Where the first aside in brackets ends (just after its closing bracket), or -1.
    private static int AfterAside(string text)
    {
        var open = text.IndexOf('(', StringComparison.Ordinal);
        if (open < 0)
        {
            return -1;
        }

        for (var i = open; i < text.Length; i++)
        {
            if (text[i] == ')' && Depth(text, i + 1) == 0)
            {
                return i + 1;
            }
        }

        return -1;
    }

    // How deep in brackets, or in a quoted name ("Stale: 90 days"), the text is just before <paramref name="end"/>.
    private static int Depth(string text, int end)
    {
        var depth = 0;
        var quoted = false;
        for (var i = 0; i < end; i++)
        {
            if (text[i] == '"')
            {
                quoted = Quote(text, i, quoted);
            }
            else if (!quoted)
            {
                depth += text[i] == '(' ? 1 : text[i] == ')' && depth > 0 ? -1 : 0;
            }
        }

        return depth + (quoted ? 1 : 0);
    }

    // A quote closes an open one, or opens one when another follows: a stray quote quotes nothing.
    private static bool Quote(string text, int at, bool quoted) => !quoted && text.IndexOf('"', at + 1) > at;

    private static int OutsideBrackets(string text, string marks)
    {
        var depth = 0;
        var quoted = false;
        for (var i = 0; i < text.Length - 1; i++)
        {
            if (text[i] == '"')
            {
                quoted = Quote(text, i, quoted);
                continue;
            }

            if (quoted)
            {
                continue;
            }

            switch (text[i])
            {
                case '(':
                    depth++;
                    break;
                case ')' when depth > 0:
                    depth--;
                    break;
                case var mark when depth == 0 && marks.Contains(mark, StringComparison.Ordinal) && text[i + 1] == ' ':
                    return i;
            }
        }

        return -1;
    }

    // Asides in brackets go whole, nested ones too ("Home (beta)"); a bracket that's never closed stays as it is.
    private static string WithoutAsides(string text)
    {
        var kept = new System.Text.StringBuilder(text.Length);
        var depth = 0;
        var start = 0;
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] == '(')
            {
                if (depth++ == 0)
                {
                    start = i;
                }
            }
            else if (text[i] == ')' && depth > 0 && --depth == 0)
            {
                // The space before the aside goes with it.
                while (kept.Length > 0 && kept[^1] == ' ')
                {
                    kept.Length--;
                }

                continue;
            }

            if (depth == 0)
            {
                kept.Append(text[i]);
            }
        }

        return depth > 0 ? kept.Append(text, start, text.Length - start).ToString() : kept.ToString();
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

    [GeneratedRegex(@"(?<=^|[\s(])(?:(?=[A-Za-z_\-+/=]*\d)[A-Za-z0-9_\-+/=]{24,}|[A-Za-z0-9_\-+/=]{40,})(?=$|[\s,;:)]|\.(?:\s|$))", RegexOptions.CultureInvariant)]
    private static partial Regex LongToken();

    // What's left of ", key ID 1a2b..." once the ID itself is gone.
    [GeneratedRegex(@"(?:, key ID|, key| with the key| by key ID)\s*(?=[,.;()]|$)", RegexOptions.CultureInvariant)]
    private static partial Regex KeyIdPhrase();

    [GeneratedRegex(@"^import row (?<line>\d+) \((?<target>[^,()]+?)[,)].*\): (?<state>[^.]+)\.?$", RegexOptions.CultureInvariant)]
    private static partial Regex ImportRow();

    [GeneratedRegex(@": 0 of \d+ steps done\.?$", RegexOptions.CultureInvariant)]
    private static partial Regex NothingOffboarded();

    [GeneratedRegex(@": already that way\.?$", RegexOptions.CultureInvariant)]
    private static partial Regex ImportRowUnchanged();

    [GeneratedRegex(@"\s{2,}", RegexOptions.CultureInvariant)]
    private static partial Regex Spaces();

    [GeneratedRegex(@"^Settings changed by (?<admin>.+?) in (?<section>[^:]+?):", RegexOptions.CultureInvariant)]
    private static partial Regex SettingsChanged();

    // Up to the last ") as a Dock host", so a name may hold brackets of its own.
    [GeneratedRegex(@"^(?<admin>\S+) paired (?<origin>\S+) \((?<name>.*)\) as a Dock host:", RegexOptions.CultureInvariant)]
    private static partial Regex Paired();

    [GeneratedRegex(@"^(?<admin>\S+) registered the app (?<client>\S+) \((?<name>.*)\) to sign in with SHIP:", RegexOptions.CultureInvariant)]
    private static partial Regex AppRegistered();

    [GeneratedRegex(@"^(?<admin>\S+) changed the app (?<client>\S+?):", RegexOptions.CultureInvariant)]
    private static partial Regex AppChanged();

    [GeneratedRegex(@"^(?<admin>\S+) removed the app (?<client>\S+) \((?<name>.*)\): it can't sign anyone in", RegexOptions.CultureInvariant)]
    private static partial Regex AppRemoved();

    [GeneratedRegex(@"^(?<admin>\S+) made a new client secret for the app (?<client>\S+?)\.(?:\s|$)", RegexOptions.CultureInvariant)]
    private static partial Regex AppSecret();

    [GeneratedRegex(@"^(?<admin>\S+) turned the read-only directory feed (?<state>on|off) for the app (?<client>\S+) \((?<name>.*)\)\. It reads", RegexOptions.CultureInvariant)]
    private static partial Regex FeedSwitched();
}
