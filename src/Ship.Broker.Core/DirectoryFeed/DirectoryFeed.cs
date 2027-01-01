using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Oidc;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.DirectoryFeed;

/// <summary>
/// The directory feed (suite contract C24, docs/directory-feed.md): a snapshot of what one app may see, and the changes since
/// a cursor. SHIP reads the directory in full (at most every <see cref="MinimumReadInterval"/>, and again after a change SHIP
/// made, see <see cref="Expire"/>), works out what the app sees and
/// compares it with the last read, so a change is whatever differs: a person enabled, locked or renamed, a group's members, someone
/// entering or leaving the app's scope, a deletion. That needs no change counters, so it works the same for any directory behind
/// <see cref="IDirectoryFeedSource"/>. The comparison and its log are kept in memory, so a restart (or a changed scope) ends every
/// cursor and the app starts again from a snapshot, as the contract says it must be ready to.
/// </summary>
public sealed partial class DirectoryFeed(IDirectoryFeedSource source, TimeProvider time, ILogger<DirectoryFeed> logger, PersonKinds? kinds = null)
{
    public const int DefaultPageSize = 200;
    public const int MaxPageSize = 500;
    public const int MaxLogEntries = 200_000;
    public static readonly TimeSpan MinimumReadInterval = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan LogRetention = TimeSpan.FromHours(24);

    private const string CursorPrefix = "c1";
    private const string PagePrefix = "s1";

    private readonly ConcurrentDictionary<string, State> _states = new(StringComparer.Ordinal);

    // Counts the changes SHIP committed. A read answers from the cache only if it started after the last of them.
    private long _changes;

    /// <summary>
    /// A change to the directory committed (or may have): every app's next call reads the directory again. Nothing kept is
    /// edited or dropped, so cursors, deletion records and snapshots stand. There is no way to call this from outside.
    /// </summary>
    public void Expire() => Interlocked.Increment(ref _changes);

    /// <summary>What a call came to: a page, or why there isn't one.</summary>
    public sealed record Outcome(DirectoryFeedPage? Page, string? ErrorCode)
    {
        public static Outcome Of(DirectoryFeedPage page) => new(page, null);

        public static Outcome Failed(string code) => new(null, code);
    }

    /// <summary>
    /// Adds the feed. A directory with no <see cref="IDirectoryFeedSource"/> (direct LDAP mode, for now) gets one that can't
    /// read, so the feed answers "unavailable" there.
    /// </summary>
    public static void Register(IServiceCollection services)
    {
        services.TryAddSingleton<IDirectoryFeedSource, NoDirectoryFeedSource>();
        services.TryAddSingleton<IPersonKindStore, InMemoryPersonKindStore>();
        services.AddSingleton<PersonKinds>();
        services.AddSingleton<DirectoryFeed>();
        services.AddSingleton<ISettingsNotice, DirectoryFeedNotice>();
        services.AddSingleton<IBrokerOperation>(provider => ActivatorUtilities.CreateInstance<DirectoryFeedOperation>(provider, DirectoryFeedOperations.Snapshot));
        services.AddSingleton<IBrokerOperation>(provider => ActivatorUtilities.CreateInstance<DirectoryFeedOperation>(provider, DirectoryFeedOperations.Changes));
    }

    /// <summary>
    /// The apps among <paramref name="clients"/> whose last read found a group their settings name that doesn't resolve, with that
    /// group, for Settings. One whose settings changed since, or whose feed was turned off, isn't listed.
    /// </summary>
    public IReadOnlyList<(OidcClient Client, string Group)> Unresolved(IReadOnlyList<OidcClient> clients)
    {
        ArgumentNullException.ThrowIfNull(clients);
        var found = new List<(OidcClient, string)>();
        foreach (var client in clients)
        {
            if (client is { DirectoryFeed: true } && _states.TryGetValue(client.ClientId, out var state) && state.Unresolved is { } group &&
                state.Fingerprint == DirectoryFeedScope.For(client).Fingerprint)
            {
                found.Add((client, group));
            }
        }

        return found;
    }

    /// <summary>
    /// A page of everything the app sees now. <paramref name="page"/> is the previous page's <c>Next</c>, or null for the first.
    /// The cursor is taken before the first page is read and repeated on every page, so changes made while the app pages through
    /// are in its first <see cref="ChangesAsync"/>. Throws <see cref="DirectoryFeedUnreadableException"/> when the directory can't be read.
    /// </summary>
    public async Task<Outcome> SnapshotAsync(DirectoryFeedScope scope, string? page, int limit, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(scope);
        limit = Math.Clamp(limit, 1, MaxPageSize);
        var state = await RefreshedAsync(scope, cancellationToken);
        lock (state.Gate)
        {
            long seq;
            Guid? after = null;
            if (page is null)
            {
                seq = state.Seq;
            }
            // A page whose cursor the log no longer reaches is as dead as that cursor, so the app hears now, not after the last page.
            else if (!TryParse(page, PagePrefix, state, out seq, out var rest) || !Guid.TryParseExact(rest, "D", out var last) ||
                seq < state.BaseSeq || seq > state.Seq)
            {
                return Outcome.Failed(ResyncCode(state, page));
            }
            else
            {
                after = last;
            }

            var ordered = state.Current.Keys
                .Where(id => after is null || Compare(id, after.Value) > 0)
                .OrderBy(id => id, Comparer<Guid>.Create(Compare))
                .Take(limit + 1)
                .ToList();
            var more = ordered.Count > limit;
            var taken = ordered.Take(limit).ToList();
            var next = more ? $"{PagePrefix}.{state.Epoch}.{seq.ToString(CultureInfo.InvariantCulture)}.{taken[^1]:D}" : null;
            var people = state.Current.Values.Count(entry => entry.Item.Type == DirectoryFeedTypes.User);
            return Outcome.Of(new DirectoryFeedPage(
                [.. taken.Select(id => state.Current[id].Item)], next, Cursor(state, seq), more,
                new DirectoryFeedTotals(people, state.Current.Count - people)));
        }
    }

    /// <summary>What changed since <paramref name="cursor"/>; a cursor SHIP doesn't recognise, or has forgotten, needs a snapshot.</summary>
    public async Task<Outcome> ChangesAsync(DirectoryFeedScope scope, string cursor, int limit, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(cursor);
        limit = Math.Clamp(limit, 1, MaxPageSize);
        var state = await RefreshedAsync(scope, cancellationToken);
        lock (state.Gate)
        {
            if (!TryParse(cursor, CursorPrefix, state, out var seq, out var rest) || rest.Length != 0 || seq < state.BaseSeq || seq > state.Seq)
            {
                return Outcome.Failed(ResyncCode(state, cursor));
            }

            var changes = state.Log.Where(entry => entry.Seq > seq).Take(limit + 1).ToList();
            var more = changes.Count > limit;
            changes = [.. changes.Take(limit)];
            var newest = changes.Count == 0 ? state.Seq : changes[^1].Seq;
            return Outcome.Of(new DirectoryFeedPage([.. changes.Select(entry => entry.Item)], null, Cursor(state, newest), more));
        }
    }

    private async Task<State> RefreshedAsync(DirectoryFeedScope scope, CancellationToken cancellationToken)
    {
        var fingerprint = scope.Fingerprint;
        var state = _states.AddOrUpdate(
            scope.ClientId,
            _ => new State(fingerprint),
            (_, existing) => existing.Fingerprint == fingerprint ? existing : new State(fingerprint));
        await state.Reading.WaitAsync(cancellationToken);
        try
        {
            var now = time.GetUtcNow();
            // Taken before reading, so a change that commits while this read runs leaves it expired.
            var changes = Interlocked.Read(ref _changes);
            if (state.Refreshed is { } last && state.ReadAt == changes && now >= last && now - last < MinimumReadInterval)
            {
                return state.Unresolved is { } group ? throw new DirectoryFeedGroupUnresolvedException(group) : state;
            }

            IReadOnlyList<FeedSourceUser> users;
            IReadOnlyList<FeedSourceGroup> groups;
            try
            {
                users = await source.ReadUsersAsync(cancellationToken);
                groups = await source.ReadGroupsAsync(cancellationToken);
            }
#pragma warning disable CA1031 // Whatever went wrong, there's no answer rather than a list that may be cut short.
            catch (Exception ex) when (ex is not OperationCanceledException and not DirectoryFeedUnreadableException)
#pragma warning restore CA1031
            {
                LogUnreadable(logger, ex, scope.ClientId);
                throw new DirectoryFeedUnreadableException("The directory couldn't be read.", ex);
            }

            DirectoryFeedModel.Result model;
            try
            {
                model = DirectoryFeedModel.Compute(users, groups, scope, kinds?.Rules());
            }
            catch (DirectoryFeedGroupUnresolvedException ex)
            {
                // It stays so until someone changes a group or the settings, so it's kept like a read: no full read per call.
                LogGroupUnresolved(logger, ex.Group, scope.ClientId);
                state.Unresolved = ex.Group;
                state.Refreshed = now;
                state.ReadAt = changes;
                throw;
            }

            lock (state.Gate)
            {
                Apply(state, model, now);
                state.Unresolved = null;
                state.Refreshed = now;
                state.ReadAt = changes;
            }

            return state;
        }
        finally
        {
            state.Reading.Release();
        }
    }

    // What differs from the last read becomes log entries, in an order that doesn't matter to the app (it resolves ids afterwards).
    private static void Apply(State state, DirectoryFeedModel.Result model, DateTimeOffset now)
    {
        foreach (var (id, item) in model.Items)
        {
            if (state.Current.TryGetValue(id, out var old) && Same(old.Item, item))
            {
                continue;
            }

            var stamped = item with { ChangedAt = now };
            state.Current[id] = new Entry(stamped);
            state.Log.Add(new LogEntry(++state.Seq, now, stamped));
        }

        foreach (var id in state.Current.Keys.Where(id => !model.Items.ContainsKey(id)).ToList())
        {
            var old = state.Current[id].Item;
            var exists = old.Type == DirectoryFeedTypes.User ? model.ExistingUsers.Contains(id) : model.ExistingGroups.Contains(id);
            state.Current.Remove(id);
            state.Log.Add(new LogEntry(++state.Seq, now, new DirectoryFeedItem(
                old.Type, id, Deleted: true, Reason: exists ? DirectoryFeedReasons.OutOfScope : DirectoryFeedReasons.Deleted, ChangedAt: now)));
        }

        // Old entries go, but the log keeps what an app that was away a day would still need.
        var drop = 0;
        while (drop < state.Log.Count && (now - state.Log[drop].At > LogRetention || state.Log.Count - drop > MaxLogEntries))
        {
            drop++;
        }

        if (drop > 0)
        {
            state.BaseSeq = state.Log[drop - 1].Seq;
            state.Log.RemoveRange(0, drop);
        }
    }

    // Everything but when SHIP saw it; the member lists by value, as records compare lists by reference.
    private static bool Same(DirectoryFeedItem old, DirectoryFeedItem item) =>
        old with { ChangedAt = null, Members = null, MemberGroups = null } == item with { ChangedAt = null, Members = null, MemberGroups = null } &&
        (old.Members ?? []).SequenceEqual(item.Members ?? []) && (old.MemberGroups ?? []).SequenceEqual(item.MemberGroups ?? []);

    private static string Cursor(State state, long seq) => $"{CursorPrefix}.{state.Epoch}.{seq.ToString(CultureInfo.InvariantCulture)}";

    // "c1.<epoch>.<seq>" or "s1.<epoch>.<seq>.<id>": false for anything else, or another arrangement's epoch.
    private static bool TryParse(string value, string prefix, State state, out long seq, out string rest)
    {
        seq = 0;
        rest = string.Empty;
        var parts = value.Split('.', 4);
        if (value.Length > 200 || parts.Length < 3 || parts[0] != prefix || parts[1] != state.Epoch ||
            !long.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out seq))
        {
            return false;
        }

        rest = parts.Length == 4 ? parts[3] : string.Empty;
        return true;
    }

    // Before the arrangement was part of them, cursors and page tokens carried 16 hex digits alone. An app holding one may have
    // been sent entries the feed no longer lists (app accounts, Administrator and Guest), so it's told to start over for that.
    // Every cursor and page token carries the arrangement it was made under, so a changed one can be told from the rest
    // (too old, from before a restart, or not SHIP's at all), even after a restart.
    private static string ResyncCode(State state, string value) =>
        value.Split('.') is [CursorPrefix or PagePrefix, var epoch, _, ..] && epoch.Split('-') switch
        {
            [{ Length: 16 } old] => old.All(char.IsAsciiHexDigitLower),
            [{ Length: 16 } fingerprint, { Length: 16 }] => fingerprint != state.Fingerprint,
            _ => false,
        }
            ? DirectoryFeedErrorCodes.FilterChanged
            : DirectoryFeedErrorCodes.ResyncRequired;

    // Guids by their text, so the order is the one the app sees and stays the same from one page to the next.
    private static int Compare(Guid left, Guid right) => string.CompareOrdinal(left.ToString("D"), right.ToString("D"));

    [LoggerMessage(EventId = 8450, Level = LogLevel.Warning, Message = "The directory feed for {Client} couldn't read the directory, so it has no answer.")]
    private static partial void LogUnreadable(ILogger logger, Exception exception, string client);

    [LoggerMessage(EventId = 8457, Level = LogLevel.Warning, Message = "The directory feed for {Client} has no answer: the group '{Group}' in its settings doesn't resolve to exactly one group. Was it renamed or removed?")]
    private static partial void LogGroupUnresolved(ILogger logger, string group, string client);

    private sealed record Entry(DirectoryFeedItem Item);

    private sealed record LogEntry(long Seq, DateTimeOffset At, DirectoryFeedItem Item);

    private sealed class State(string fingerprint)
    {
        public string Fingerprint { get; } = fingerprint;

        // New with every arrangement and every start, so an older cursor never matches.
        public string Epoch { get; } = $"{fingerprint}-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}";

        // The group in the settings the last read couldn't resolve, so there is no answer until a read can.
        public string? Unresolved { get; set; }

        public Lock Gate { get; } = new();

        public SemaphoreSlim Reading { get; } = new(1, 1);

        public Dictionary<Guid, Entry> Current { get; } = [];

        public List<LogEntry> Log { get; } = [];

        public long Seq { get; set; }

        public long BaseSeq { get; set; }

        public DateTimeOffset? Refreshed { get; set; }

        // How many changes had committed when that read started.
        public long ReadAt { get; set; }
    }
}
