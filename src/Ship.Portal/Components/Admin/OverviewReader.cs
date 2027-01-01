using System.Globalization;
using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Components.Common;
using Ship.Portal.Favorites;
using Ship.Portal.History;
using Ship.Portal.Profile;
using Ship.Portal.Settings;

namespace Ship.Portal.Components.Admin;

/// <summary>
/// Reads the console Overview's tiles through the admin's own broker calls. Admin opens on this page, and most reads are
/// written to the event log, so every answer is remembered per admin for a few minutes: coming back or reloading reads
/// nothing again until it runs out or the admin asks.
/// </summary>
internal sealed class OverviewReader(
    QueriesClient queries, ReportsClient reports, HygieneClient hygiene, HistoryClient history, FamilyClient family, AuthenticatorClient authenticators,
    OverviewCache cache, ShipModeStore modes)
{
    public const int ExpiryDays = 14;
    private const int ChangesShown = 6;

    /// <summary>How many pages of activity Recent changes reads at most to find them.</summary>
    internal const int MaxChangePages = 4;

    // Reads and searches, which the log records too: not changes anyone made. What SHIP does on a schedule has no actor.
    private static readonly HashSet<int> ReadEvents = [7306, 7350, 7500, 7502, 7572, 7620, 7623, 7640, 7656, 7657];

    private static readonly HashSet<string> ChangeFeatures =
        ["admin", "lifecycle", "secrets", "queries", "recycle-bin", "password-policies", "delegation", "helpdesk", "hygiene", "settings"];

    private bool Home => modes.IsHome;

    public Task<OverviewValue> LockedOutAsync(ClaimsPrincipal user, bool fresh) =>
        CachedAsync(user, "locked", fresh, OverviewCache.ShortLifetime, () => QueryAsync(user, "locked-out-users", [],
            total => total == 0 ? "Nobody is locked out." : Home ? "Too many wrong passwords. Unlock them once you know it was them." : "Locked after too many wrong passwords."));

    public Task<OverviewValue> ExpiringAsync(ClaimsPrincipal user, bool fresh) =>
        CachedAsync(user, "expiring", fresh, OverviewCache.Lifetime, () => QueryAsync(user, "password-expiring",
            new() { ["days"] = ExpiryDays.ToString(CultureInfo.InvariantCulture) },
            total => total == 0 ? $"No password ends in the next {ExpiryDays} days." : $"Ending in the next {ExpiryDays} days."));

    public Task<OverviewValue> NoAuthenticatorAsync(ClaimsPrincipal user, bool fresh) =>
        CachedAsync(user, "authenticator", fresh, OverviewCache.Lifetime, async () =>
        {
            // With no second factor at sign-in (apps off, or on but never asked for; passkeys only stand in for the code),
            // counting who hasn't set one up warns about every person for something none of them can do: one warning for
            // the admin instead.
            var offered = await authenticators.GetMineAsync(user, CancellationToken.None);
            // Only a broker too old to know the operation falls back to counting people; any other failure means this
            // can't be checked, rather than a per-person warning that may not apply.
            if (offered.Value is null && offered.ErrorCode != BrokerErrorCodes.UnknownOperation)
            {
                return Failed(offered.ErrorCode, offered.ErrorMessage);
            }

            if (offered.Value is { Enabled: false })
            {
                return NoSecondFactor;
            }

            if (offered.Value is { AskedAtSignIn: false })
            {
                return NotAskedAtSignIn;
            }

            var result = await reports.EnrollmentAsync(user, null, CancellationToken.None);
            if (result.Value is not { } report)
            {
                return Failed(result.ErrorCode, result.ErrorMessage);
            }

            if (report.NotInUse.Contains("Authenticator app"))
            {
                return NoSecondFactor;
            }

            var missing = report.Total.Users - report.Total.Authenticator;
            var note = missing == 0 ? "Everyone has one." : $"Of {Figure(report.Total.Users, false)} who can sign in. The enrollment report has the totals.";
            return new OverviewValue(Figure(missing, report.Truncated), report.Truncated ? $"{note} Only the first ones were counted." : note);
        });

    /// <summary>What the authenticator tile says when authenticator apps are off, so SHIP offers no second factor at sign-in.</summary>
    internal static readonly OverviewValue NoSecondFactor = new("Off",
        "SHIP doesn't offer a second factor, so signing in to SHIP with a password asks for nothing more. Turn on authenticator apps in Settings to offer one.");

    /// <summary>What it says when apps are on but signing in never asks for their code.</summary>
    internal static readonly OverviewValue NotAskedAtSignIn = new("Off",
        "SHIP doesn't offer a second factor: authenticator apps are on, but \u201cAsk for a code when signing in\u201d is set to Never in Settings, Authenticator app.");

    public Task<OverviewValue> StaleAsync(ClaimsPrincipal user, bool fresh) =>
        CachedAsync(user, "stale", fresh, OverviewCache.Lifetime, async () =>
        {
            var result = await hygiene.StaleAsync(user, new StaleFilter(), CancellationToken.None);
            if (result.Value is not { } stale)
            {
                return Failed(result.ErrorCode, result.ErrorMessage);
            }

            var what = Home ? "people and devices" : "accounts";
            var note = stale.Accounts.Count == 0
                ? $"No {what} have gone unused."
                : $"{char.ToUpperInvariant(what[0])}{what[1..]} not signed in for {stale.InactiveDays} days, or never.";
            return new OverviewValue(Figure(stale.Accounts.Count, stale.Truncated), note);
        });

    public Task<OverviewValue> KidsAsync(ClaimsPrincipal user, bool fresh) =>
        CachedAsync(user, "kids", fresh, OverviewCache.ShortLifetime, async () =>
        {
            var result = await family.GetOverviewAsync(user, CancellationToken.None);
            if (result.Value is not { } overview)
            {
                return Failed(result.ErrorCode, result.ErrorMessage);
            }

            if (overview.Kids.Count == 0)
            {
                return new OverviewValue("0", "No kids' accounts yet.");
            }

            var held = overview.Kids.Count(kid => kid.Paused || kid.AtBedtime || kid.LockedOut);
            return new OverviewValue(Figure(overview.Kids.Count, overview.Truncated),
                held == 0 ? "Nobody is paused, past bedtime or locked out." : $"{held} paused, past bedtime or locked out.");
        });

    public Task<OverviewValue> RecentAsync(ClaimsPrincipal user, bool fresh) =>
        CachedAsync(user, "recent", fresh, OverviewCache.Lifetime, async () =>
        {
            // What SHIP does by itself (an ID token at each sign-in, a portal reading the feed every minute) can fill a whole
            // page, so it reads on, a few pages at most, until it has enough changes.
            var changes = new List<OverviewLine>();
            AdminActivityPage? first = null;
            var more = true;
            for (var index = 0; index < MaxChangePages && more && changes.Count < ChangesShown; index++)
            {
                var result = await history.SearchAsync(user, new ActivityFilter(), index, AdminActivityRequest.MaxPageSize, CancellationToken.None, first);
                if (result.Value is not { } page)
                {
                    if (first is null)
                    {
                        return Failed(result.ErrorCode, result.ErrorMessage);
                    }

                    // A later page that can't be read: what the first ones found still stands.
                    var partial = changes.Count > 0 ? "The latest changes found. Activity has everything."
                        : "No changes in the latest activity, and SHIP couldn't read further back. Activity has everything.";
                    return new OverviewValue(string.Empty, partial, changes);
                }

                first ??= page;
                more = page.HasMore;
                changes.AddRange(page.Events.Where(IsChange).Select(entry => (entry, Headline: OverviewChanges.Headline(entry)))
                    .Where(change => change.Headline is not null).Take(ChangesShown - changes.Count)
                    .Select(change => new OverviewLine($"{ShipText.DateTime(change.entry.Time)}: {change.Headline}")));
            }

            var note = changes.Count > 0 ? "The latest changes made in SHIP."
                : more ? "No changes in the latest activity. Activity has everything."
                : "No recent changes. Activity has everything.";
            return new OverviewValue(string.Empty, note, changes);
        });

    // Only changes that were made: a refusal or a failure isn't one. A few changes are logged as warnings because they weaken
    // something or touch the admin's own account, and those still count.
    internal static bool IsChange(AdminActivityEvent entry) =>
        !string.IsNullOrEmpty(entry.Actor) && entry.Feature is { } feature && ChangeFeatures.Contains(feature) && !ReadEvents.Contains(entry.EventId) &&
        (entry.Outcome == AdminActivityOutcome.Succeeded || (entry.Outcome == AdminActivityOutcome.Refused && WarnedChanges.Contains(entry.EventId)));

    // Changes made, logged as warnings: offboarding, an invite link, making an account or a password policy easier to
    // attack, risky permissions, the admin's own account, the directory feed switch; and changes only partly applied, each
    // logged only once part of it was done (a password reset whose other steps didn't follow, by an admin or the helpdesk;
    // a rename that changed some names; account settings partly saved; a restore that brought back some of the OUs).
    private static readonly HashSet<int> WarnedChanges = [7004, 7020, 7022, 7204, 7401, 7402, 7453, 7485, 7534, 7571, 7602, 8451];

    // Wording differs between the modes, so each keeps its own answer.
    private Task<OverviewValue> CachedAsync(ClaimsPrincipal user, string tile, bool fresh, TimeSpan lifetime, Func<Task<OverviewValue>> read) =>
        cache.GetAsync(AdminPins.KeyFor(user), Home ? $"home:{tile}" : tile, fresh, lifetime, read);

    private async Task<OverviewValue> QueryAsync(ClaimsPrincipal user, string query, Dictionary<string, string> parameters, Func<int, string> note)
    {
        var result = await queries.RunAsync(user, QuerySpec.BuiltIn(query, parameters), 0, CancellationToken.None);
        return result.Value is { } found
            ? new OverviewValue(Figure(found.Total, found.Truncated), note(found.Total))
            : Failed(result.ErrorCode, result.ErrorMessage);
    }

    private static OverviewValue Failed(string? code, string? message) => OverviewValue.Failed(ShipText.Describe(code, message), code);

    private static string Figure(int count, bool more) => count.ToString("N0", CultureInfo.InvariantCulture) + (more ? "+" : string.Empty);
}
