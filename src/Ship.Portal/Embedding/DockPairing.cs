using System.Globalization;
using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Nodes;
using Ship.Channel;
using Ship.Core.Dock;
using Ship.Portal.Broker;

namespace Ship.Portal.Embedding;

/// <summary>
/// Pairs and unpairs Dock hosts by changing the broker policy's <c>Dock</c> section through Settings, as the admin: the
/// broker checks an admin with a recent sign-in, refuses a change made from an older copy (then this reads again and
/// retries), and records it (event 8001). The portal never keeps a list of its own.
/// </summary>
internal sealed partial class DockPairing(SettingsClient settings, DockHosts hosts, TimeProvider time, ILogger<DockPairing> logger)
{
    public const string Section = "Dock";
    private const string HostsKey = "Hosts";
    private const int Attempts = 3;

    /// <summary>The outcome: saved, or the broker's error code, or what Settings said was wrong.</summary>
    /// <param name="Removed">For an unpairing: the host was there and is gone now (false when it wasn't paired any more).</param>
    /// <param name="RemovedAccountPages">For an unpairing: what was removed had the account and password pages.</param>
    public sealed record Outcome(bool Saved, string? ErrorCode = null, string? Problem = null, bool Removed = false, bool RemovedAccountPages = false)
    {
        /// <summary>For a pairing: everything works inside the host now.</summary>
        public bool FullApp { get; init; }

        /// <summary>What the saved change did to "Always open SHIP inside" (<see cref="OpenInsideChanges(SettingsSection?, SettingsSection)"/>).</summary>
        public IReadOnlyList<(string Origin, string? Tab)> OpenInside { get; init; } = [];
    }

    /// <summary>Adds the host (or replaces its earlier pairing) with exactly what the admin approved.</summary>
    /// <param name="fullApp">
    /// The admin's "Everything works inside" choice, or null when the page couldn't offer it (a broker that doesn't know it):
    /// then what's stored stays.
    /// </param>
    public async Task<Outcome> PairAsync(
        ClaimsPrincipal user, DockPairingRequest request, IReadOnlyList<string> approved, IReadOnlyList<string> surfaces, bool directorySearch, bool allowConsole,
        bool accountPages, bool openInside, string tab, CancellationToken cancellationToken, bool? fullApp = null)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(surfaces);
        var entry = new JsonObject
        {
            ["Origin"] = request.Origin,
            ["Name"] = request.Name.Length > 0 ? request.Name : null,
            ["Capabilities"] = new JsonArray([.. approved.Select(token => (JsonNode)JsonValue.Create(token))]),
            ["Surfaces"] = new JsonArray([.. surfaces.Select(name => (JsonNode)JsonValue.Create(name))]),
            ["Search"] = directorySearch ? "PagesAndDirectory" : "Pages",
            ["AllowConsole"] = allowConsole,
            ["AccountPages"] = accountPages,
            ["PairedAt"] = time.GetUtcNow().ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
            ["PairedBy"] = user.Identity?.Name,
        };
        // Left out when they're the defaults, which missing means.
        if (openInside)
        {
            entry["OpenInside"] = true;
        }

        if (openInside || tab != DockTab.Default)
        {
            entry["Tab"] = tab;
        }

        // Written even when off, so the broker's upgrade never turns it on over the admin's choice. Not offered means a broker
        // that may not know it, and refuses settings it doesn't know.
        if (fullApp is { } chosen)
        {
            entry["FullApp"] = chosen && allowConsole && accountPages;
        }

        var everything = false;
        var outcome = await ChangeAsync(user, list =>
        {
            // Re-approval keeps the portal's security phrase and whether it shows, and "Everything works inside" when it
            // wasn't offered.
            var earlier = list.FirstOrDefault(host => IsOrigin(host, request.Origin));
            var phrase = earlier is null ? null : Field(earlier, "SecurityPhrase")?.DeepClone();
            var shown = earlier is null ? null : Field(earlier, "ShowSecurityPhrase")?.DeepClone();
            var kept = earlier is null ? null : Field(earlier, "FullApp")?.DeepClone();
            list.RemoveAll(host => IsOrigin(host, request.Origin));
            // Only one portal can have it: ticked here, it's off for the others.
            foreach (var other in openInside ? list.Where(host => IsOn(host, "OpenInside")) : [])
            {
                foreach (var key in other.Select(pair => pair.Key).Where(key => key.Equals("OpenInside", StringComparison.OrdinalIgnoreCase)).ToList())
                {
                    other[key] = false;
                }
            }

            // A copy each time: a retry after a conflict builds a new list.
            var added = (JsonObject)entry.DeepClone();
            if (phrase is not null)
            {
                added["SecurityPhrase"] = phrase;
            }

            if (shown is not null)
            {
                added["ShowSecurityPhrase"] = shown;
            }

            if (fullApp is null && kept is not null)
            {
                added["FullApp"] = kept;
            }

            everything = allowConsole && accountPages && Field(added, "FullApp") is JsonValue flag && flag.GetValueKind() == JsonValueKind.True;
            list.Add(added);
            return true;
        }, cancellationToken);
        return outcome with { FullApp = outcome.Saved && everything };
    }

    /// <summary>What a paired host may do now, as stored in the policy.</summary>
    public sealed record Approval(IReadOnlyList<string> Capabilities, bool DirectorySearch, bool AllowConsole, bool AccountPages)
    {
        /// <summary>The surfaces approved for it (Dock 1.1 §8.3).</summary>
        public IReadOnlyList<string> Surfaces { get; init; } = [];

        /// <summary>Everything works inside it (with the console and account pages).</summary>
        public bool FullApp { get; init; }

        public bool OpenInside { get; init; }

        public string Tab { get; init; } = DockTab.Default;
    }

    /// <summary>
    /// The host's current approval, read now (as the admin) for re-approval in place (Dock §10.9): Read is false when the
    /// section can't be read, so the caller can't tell whether the host is paired; Approval is null when it isn't. Anything
    /// but a JSON true is off, and only capabilities written as text count.
    /// </summary>
    public async Task<(bool Read, Approval? Approval, bool OffersFullApp)> CurrentAsync(ClaimsPrincipal user, string origin, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);
        var read = await settings.GetAsync(user, Section, cancellationToken);
        if (read.Value?.Details.FirstOrDefault(section => section.Key == Section) is not { CanSave: true } section)
        {
            return (false, null, false);
        }

        var offers = OffersFullApp(section);
        if (Current(section).FirstOrDefault(host => IsOrigin(host, origin)) is not { } entry)
        {
            return (true, null, offers);
        }

        static bool IsTrue(JsonNode? node) => node is JsonValue value && value.GetValueKind() == JsonValueKind.True;
        static IReadOnlyList<string> Texts(JsonNode? node) => node is JsonArray list
            ? [.. list.OfType<JsonValue>().Where(value => value.GetValueKind() == JsonValueKind.String).Select(value => value.GetValue<string>())]
            : [];
        var capabilities = Texts(Field(entry, "Capabilities"));
        var search = Field(entry, "Search") is JsonValue scope && scope.TryGetValue<string>(out var text) &&
                     string.Equals(text, "PagesAndDirectory", StringComparison.OrdinalIgnoreCase);
        return (true, new Approval(capabilities, search, IsTrue(Field(entry, "AllowConsole")), IsTrue(Field(entry, "AccountPages")))
        {
            Surfaces = Texts(Field(entry, "Surfaces")),
            FullApp = IsTrue(Field(entry, "FullApp")),
            OpenInside = IsOn(entry, "OpenInside"),
            Tab = TabOf(entry),
        }, offers);
    }

    /// <summary>
    /// Whether the broker knows "Everything works inside" (it describes the setting). A portal updated before its broker
    /// doesn't offer it, so there's no choice the broker's later upgrade could override.
    /// </summary>
    internal async Task<bool> OffersFullAppAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        (await settings.GetAsync(user, Section, cancellationToken)).Value?.Details.FirstOrDefault(section => section.Key == Section) is { } section &&
        OffersFullApp(section);

    internal static bool OffersFullApp(SettingsSection section) =>
        section.Fields.FirstOrDefault(field => string.Equals(field.Key, HostsKey, StringComparison.OrdinalIgnoreCase))?.Fields?
            .Any(field => string.Equals(field.Key, "FullApp", StringComparison.OrdinalIgnoreCase)) == true;

    /// <summary>
    /// Removes the host; saved (with nothing to do) when it wasn't paired. Says what the saved attempt removed (a retry after
    /// a conflict looks again), so the audit trail follows what really changed.
    /// </summary>
    public async Task<Outcome> UnpairAsync(ClaimsPrincipal user, string origin, CancellationToken cancellationToken)
    {
        var removed = false;
        var accountPages = false;
        var outcome = await ChangeAsync(user, list =>
        {
            var gone = list.Where(host => IsOrigin(host, origin)).ToList();
            removed = gone.Count > 0;
            accountPages = gone.Any(host => Field(host, "AccountPages") is JsonValue flag && flag.GetValueKind() == JsonValueKind.True);
            list.RemoveAll(host => IsOrigin(host, origin));
            return removed;
        }, cancellationToken);
        return outcome.Saved ? outcome with { Removed = removed, RemovedAccountPages = removed && accountPages } : outcome;
    }

    /// <summary>
    /// SHIP's tab for a paired host follows the tab its welcome gave (Dock §9.1), only while the admin left the default. The
    /// tab must already be normalized and valid. Says whether it was saved now.
    /// </summary>
    public async Task<bool> AdoptWelcomeTabAsync(ClaimsPrincipal user, string origin, string tab, CancellationToken cancellationToken)
    {
        if (!DockTab.IsValid(tab) || tab == DockTab.Default)
        {
            return false;
        }

        var adopted = false;
        var outcome = await ChangeAsync(user, list =>
        {
            adopted = list.FirstOrDefault(host => IsOrigin(host, origin)) is { } host && TabOf(host) == DockTab.Default;
            if (adopted)
            {
                list.First(host => IsOrigin(host, origin))["Tab"] = tab;
            }

            return adopted;
        }, cancellationToken);
        if (outcome.Saved && adopted)
        {
            LogWelcomeTabAdopted(logger, user.Identity?.Name ?? "someone", origin, tab);
        }

        return outcome.Saved && adopted;
    }

    [LoggerMessage(EventId = 8029, Level = LogLevel.Information,
        Message = "SHIP's tab in {Origin} now follows the tab the portal gave: {Tab} (saved while {Admin} used SHIP there; it was the default).")]
    private static partial void LogWelcomeTabAdopted(ILogger logger, string admin, string origin, string tab);

    private async Task<Outcome> ChangeAsync(ClaimsPrincipal user, Func<List<JsonObject>, bool> change, CancellationToken cancellationToken)
    {
        for (var attempt = 0; attempt < Attempts; attempt++)
        {
            var read = await settings.GetAsync(user, Section, cancellationToken);
            if (read.Value?.Details.FirstOrDefault(section => section.Key == Section) is not { } section)
            {
                return new Outcome(false, read.ErrorCode ?? SettingsErrorCodes.UnknownSection);
            }

            if (!section.CanSave)
            {
                return new Outcome(false, Problem: section.Problem);
            }

            var list = Current(section);
            var before = OpenInsideTabs(list);
            if (!change(list))
            {
                return new Outcome(true);
            }

            // Read now: the list's objects move into the new array below.
            var openInside = Differences(before, OpenInsideTabs(list));
            var values = JsonSerializer.SerializeToElement(new JsonObject { [HostsKey] = new JsonArray([.. list]) });
            var saved = await settings.UpdateAsync(user, Section, section.Version, values, [], cancellationToken, keepWritten: [HostsKey]);
            if (saved.ErrorCode == SettingsErrorCodes.Conflict)
            {
                continue;
            }

            if (saved.Value is not { } result)
            {
                return new Outcome(false, saved.ErrorCode);
            }

            if (result.Errors.Count > 0)
            {
                return new Outcome(false, Problem: string.Join(" ", result.Errors.Select(error => error.Message).Distinct(StringComparer.Ordinal)));
            }

            await hosts.RefreshNowAsync();
            return new Outcome(true) { OpenInside = openInside };
        }

        return new Outcome(false, SettingsErrorCodes.Conflict);
    }

    // The section's hosts as they are now, each as the JSON object Settings gave (so fields this portal doesn't know survive).
    private static List<JsonObject> Current(SettingsSection section) =>
        section.Fields.FirstOrDefault(field => string.Equals(field.Key, HostsKey, StringComparison.OrdinalIgnoreCase))?.Value is { ValueKind: JsonValueKind.Array } value
            ? [.. value.EnumerateArray().Select(item => JsonNode.Parse(item.GetRawText()) as JsonObject).OfType<JsonObject>()]
            : [];

    /// <summary>
    /// The hosts whose "Account and password pages" changed between two copies of the section (an edit saved in Settings): each
    /// origin with whether they're allowed now. A host added with them, or removed while it had them, counts too. Anything but
    /// a JSON true is off.
    /// </summary>
    internal static IReadOnlyList<(string Origin, bool Allowed)> AccountPagesChanges(SettingsSection? before, SettingsSection after) =>
        Changes(before, after, "AccountPages");

    /// <summary>The same for "Everything works inside the portal".</summary>
    internal static IReadOnlyList<(string Origin, bool Allowed)> FullAppChanges(SettingsSection? before, SettingsSection after) =>
        Changes(before, after, "FullApp");

    /// <summary>
    /// The same for "Show the security phrase inside the portal", which is on unless it's a JSON false. Removing a host isn't
    /// a change to it.
    /// </summary>
    internal static IReadOnlyList<(string Origin, bool Shown)> ShowSecurityPhraseChanges(SettingsSection? before, SettingsSection after)
    {
        ArgumentNullException.ThrowIfNull(after);
        var old = Flags(before, "ShowSecurityPhrase", missing: true);
        return [.. Flags(after, "ShowSecurityPhrase", missing: true)
            .Where(host => host.Value != old.GetValueOrDefault(host.Key, true))
            .Select(host => (host.Key, host.Value))];
    }

    private static IReadOnlyList<(string Origin, bool Allowed)> Changes(SettingsSection? before, SettingsSection after, string name)
    {
        ArgumentNullException.ThrowIfNull(after);
        var old = Flags(before, name, missing: false);
        var now = Flags(after, name, missing: false);
        return
        [
            .. now.Where(host => host.Value != old.GetValueOrDefault(host.Key)).Select(host => (host.Key, host.Value)),
            .. old.Where(host => host.Value && !now.ContainsKey(host.Key)).Select(host => (host.Key, false)),
        ];
    }

    // Each host's yes-or-no setting: a JSON true or false, else what missing means.
    private static Dictionary<string, bool> Flags(SettingsSection? section, string name, bool missing) =>
        (section is null ? [] : Current(section))
            .Select(host => (Origin: Field(host, "Origin") is JsonValue origin && origin.TryGetValue<string>(out var text) ? text : null,
                             On: Field(host, name) is JsonValue flag && flag.GetValueKind() is JsonValueKind.True or JsonValueKind.False
                                 ? flag.GetValueKind() == JsonValueKind.True
                                 : missing))
            .Where(host => host.Origin is not null)
            .DistinctBy(host => host.Origin, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(host => host.Origin!, host => host.On, StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// What changed between two copies of the section in "Always open SHIP inside": each origin with the tab SHIP now opens
    /// in (turned on, or the tab changed), or null when it was turned off or the host removed.
    /// </summary>
    internal static IReadOnlyList<(string Origin, string? Tab)> OpenInsideChanges(SettingsSection? before, SettingsSection after)
    {
        ArgumentNullException.ThrowIfNull(after);
        return Differences(OpenInsideTabs(before is null ? [] : Current(before)), OpenInsideTabs(Current(after)));
    }

    private static Dictionary<string, string> OpenInsideTabs(IEnumerable<JsonObject> list) =>
        list.Where(host => IsOn(host, "OpenInside") && Field(host, "Origin") is JsonValue value && value.TryGetValue<string>(out _))
            .DistinctBy(host => Field(host, "Origin")!.GetValue<string>(), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(host => Field(host, "Origin")!.GetValue<string>(), TabOf, StringComparer.OrdinalIgnoreCase);

    private static IReadOnlyList<(string Origin, string? Tab)> Differences(Dictionary<string, string> old, Dictionary<string, string> now) =>
    [
        .. old.Keys.Where(origin => !now.ContainsKey(origin)).Select(origin => (origin, (string?)null)),
        .. now.Where(host => old.GetValueOrDefault(host.Key) != host.Value).Select(host => (host.Key, (string?)host.Value)),
    ];

    private static bool IsOn(JsonObject host, string name) => Field(host, name) is JsonValue flag && flag.GetValueKind() == JsonValueKind.True;

    private static string TabOf(JsonObject host) =>
        Field(host, "Tab") is JsonValue value && value.TryGetValue<string>(out var tab) ? tab : DockTab.Default;

    private static JsonNode? Field(JsonObject host, string name) =>
        host.FirstOrDefault(pair => string.Equals(pair.Key, name, StringComparison.OrdinalIgnoreCase)).Value;

    private static bool IsOrigin(JsonObject host, string origin) =>
        host.FirstOrDefault(pair => string.Equals(pair.Key, "Origin", StringComparison.OrdinalIgnoreCase)).Value is JsonValue value &&
        value.TryGetValue<string>(out var text) && string.Equals(text, origin, StringComparison.OrdinalIgnoreCase);
}
