using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Ship.Broker.Core;
using Ship.Channel;
using Ship.Ldap;

namespace Ship.Portal.Auth;

/// <summary>
/// The same person's sign-ins to SHIP in one browser, one after another (suite contract C30 §2): each SHIP sign-in makes a
/// new session with a new <c>sid</c>, and when the same person signs in again in that browser (for example in a docked card
/// after SHIP's own idle limit), the earlier <c>sid</c>s are linked to the new session instead of being signed out of the apps
/// that got them. A linked <c>sid</c> counts as the newest session of its chain for session activity; when that session really
/// ends, every app is sent a logout token for every <c>sid</c> of the chain it was given. Another person signing in in that
/// browser ends the chain. Kept in <c>session-chains.json</c> for <see cref="Lifetime"/> after the chain's last sign-in; the
/// browser holds only a random id (<see cref="CookieName"/>), and the file only its hash.
/// </summary>
internal sealed partial class SessionChains
{
    public const string FileName = "session-chains.json";

    /// <summary>The browser's chain id (random, HttpOnly); prefixed <c>__Host-</c> over https like SHIP's other cookies.</summary>
    public const string CookieName = "ship.chain";

    /// <summary>How long after its last sign-in a chain is kept (the contract's "at least 30 days").</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromDays(30);

    /// <summary>
    /// The most sessions one chain keeps: as many as SHIP keeps sessions, so a chain under <see cref="Lifetime"/> never loses a
    /// <c>sid</c> an app still holds; the bound only stops a broken or hostile browser.
    /// </summary>
    public const int MaxMembers = SessionActivity.MaxSessions;

    /// <summary>The most chains kept; past it, expired ones go first, then the oldest, never the one signing in.</summary>
    internal const int MaxChains = 5000;

    /// <summary>The most sessions kept in all chains together, which keeps the file well under <see cref="MaxFileBytes"/>.</summary>
    internal const int MaxAllMembers = 50_000;

    /// <summary>The biggest file read back; a save that would be bigger is refused, so what's saved can always be read.</summary>
    internal const long MaxFileBytes = 32 * 1024 * 1024;

    private readonly string? _path;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, Chain> _chains = new(StringComparer.Ordinal);

    // Record id (SessionActivity.IdOf) and sid to the chain they're in.
    private readonly Dictionary<string, string> _byRecord = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _bySid = new(StringComparer.Ordinal);

    /// <summary>One session of a chain: its record id and the apps it was given its <c>sid</c> to.</summary>
    internal sealed record Member(string RecordId, IReadOnlyList<string> Clients)
    {
        // Worked out once (a hash), when the member is made or read; not saved.
        [System.Text.Json.Serialization.JsonIgnore]
        public string Sid { get; } = OidcSessionIds.ForSessionRecord(RecordId);
    }

    /// <summary>One browser's chain: the hash of its id, whose it is, and its sessions, oldest first.</summary>
    internal sealed record Chain(string Key, string AccountSid, string Account, IReadOnlyList<Member> Members, DateTimeOffset LastSignIn);

    public SessionChains(string? path, TimeProvider time, ILogger<SessionChains> logger)
    {
        _path = path;
        _time = time;
        _logger = logger;
        if (path is null || !File.Exists(path))
        {
            return;
        }

        // A save failed, the file couldn't be removed either, and no save worked since: it may still link sign-ins that were
        // ended, so it's not read. Losing the links is the safe way: apps sign in again instead of renewing.
        if (File.Exists(StaleMarkerPath(path)))
        {
            LogStale(_logger, path);
            return;
        }

        try
        {
            if (new FileInfo(path).Length > MaxFileBytes)
            {
                throw new IOException($"The file is bigger than the {MaxFileBytes} bytes it's read with.");
            }

            if (JsonSerializer.Deserialize<List<Chain>>(File.ReadAllBytes(path)) is { } chains)
            {
                foreach (var chain in chains.Where(chain => chain is { Key.Length: > 0, Members.Count: > 0 }))
                {
                    Put(chain);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            LogUnreadable(_logger, ex, path);
        }
    }

    /// <summary>What a sign-in did to the browser's chain.</summary>
    /// <param name="BrowserId">The id to give the browser now (the same one while the chain goes on).</param>
    /// <param name="Ended">Another person's chain this sign-in ended, or null: its sessions count as ended, and its apps are told.</param>
    internal sealed record Linked(string BrowserId, Chain? Ended);

    /// <summary>
    /// A session just signed in (<paramref name="recordId"/>) in the browser whose chain id is <paramref name="browserId"/>: the
    /// same person's chain takes it as its newest session; another person's chain ends and a new one starts.
    /// </summary>
    public Linked Link(string? browserId, string recordId, string accountSid, string account)
    {
        var now = _time.GetUtcNow();
        lock (_gate)
        {
            // This browser's own chain is looked up before any room is made, so making room can never take it.
            Chain? ended = null;
            var own = browserId is { Length: > 0 and <= 64 } && _chains.TryGetValue(Key(browserId), out var found) && now - found.LastSignIn <= Lifetime
                ? found
                : null;
            Prune(now, own?.Key);
            if (own is { } chain)
            {
                if (SamePerson(chain, accountSid, account))
                {
                    var members = chain.Members.Where(member => member.RecordId != recordId).Append(new Member(recordId, [])).ToList();
                    foreach (var dropped in members.Take(Math.Max(0, members.Count - MaxMembers)).ToList())
                    {
                        members.Remove(dropped);
                        Unindex(dropped);
                    }

                    Put(chain with { Members = members, LastSignIn = now });
                    Save();
                    return new Linked(browserId!, null);
                }

                Remove(chain);
                ended = chain;
            }

            var id = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
            Put(new Chain(Key(id), accountSid, account, [new Member(recordId, [])], now));
            Save();
            return new Linked(id, ended);
        }
    }

    /// <summary>
    /// The session <paramref name="recordId"/> gave its <c>sid</c> to the app <paramref name="clientId"/>. False when that couldn't
    /// be saved: the app mustn't get the sign-in, since after a restart nothing would tell it when the chain ends (kept in memory
    /// meanwhile, and saved again next time).
    /// </summary>
    public bool AddClient(string recordId, string clientId)
    {
        lock (_gate)
        {
            if (!_byRecord.TryGetValue(recordId, out var key) || !_chains.TryGetValue(key, out var chain))
            {
                return true;
            }

            if (chain.Members.Any(member => member.RecordId == recordId && member.Clients.Contains(clientId, StringComparer.Ordinal)) && !_unsaved)
            {
                return true;
            }

            var members = chain.Members.Select(member => member.RecordId == recordId && !member.Clients.Contains(clientId, StringComparer.Ordinal)
                ? member with { Clients = [.. member.Clients.TakeLast(SessionActivity.MaxOidcClients - 1), clientId] }
                : member).ToList();
            Put(chain with { Members = members });
            return Save();
        }
    }

    /// <summary>
    /// Every session of an account but <paramref name="keptRecordId"/> was ended (a password change keeps the session it was
    /// made from): every other sign-in of the account's chains leaves them, also those no longer open, and is returned so its
    /// apps are told. The kept session stays, in its own chain, wherever it was in it.
    /// </summary>
    public IReadOnlyList<(Member Member, string Account)> TrimAccount(string? accountSid, string? account, string keptRecordId)
    {
        var removed = new List<(Member, string)>();
        lock (_gate)
        {
            foreach (var chain in _chains.Values.Where(chain => SamePerson(chain, accountSid ?? string.Empty, account ?? string.Empty)).ToList())
            {
                var kept = chain.Members.Where(member => member.RecordId == keptRecordId).ToList();
                removed.AddRange(chain.Members.Where(member => member.RecordId != keptRecordId).Select(member => (member, chain.Account)));
                if (kept.Count > 0)
                {
                    Put(chain with { Members = kept });
                }
                else
                {
                    Remove(chain);
                }
            }

            if (removed.Count > 0)
            {
                Save();
            }
        }

        return removed;
    }

    /// <summary>
    /// The session that <paramref name="sid"/> stands for when <paramref name="clientId"/> names it: the newest session of its
    /// chain, and only when SHIP gave that <c>sid</c> to that app. Null otherwise (also for a <c>sid</c> in no chain).
    /// </summary>
    public string? NewestFor(string sid, string clientId)
    {
        lock (_gate)
        {
            return _bySid.TryGetValue(sid, out var key) && _chains.TryGetValue(key, out var chain) &&
                chain.Members.FirstOrDefault(member => member.Sid == sid) is { } member && member.Clients.Contains(clientId, StringComparer.Ordinal)
                ? chain.Members[^1].RecordId
                : null;
        }
    }

    /// <summary>
    /// The browser whose chain id is <paramref name="browserId"/> signed out: its chain is taken out and returned (its apps
    /// are told), or null. Only that browser has the id (in its own cookie), so no one can end another's chain with it.
    /// </summary>
    public Chain? TakeBrowser(string? browserId)
    {
        if (browserId is not { Length: > 0 and <= 64 })
        {
            return null;
        }

        lock (_gate)
        {
            if (!_chains.TryGetValue(Key(browserId), out var chain))
            {
                return null;
            }

            Remove(chain);
            Save();
            return chain;
        }
    }

    /// <summary>Whether <paramref name="sid"/> is in a chain (then only the chain decides what it stands for).</summary>
    public bool Knows(string sid)
    {
        lock (_gate)
        {
            return _bySid.ContainsKey(sid);
        }
    }

    /// <summary>
    /// The session <paramref name="recordId"/> really ended: what it takes with it is returned (its apps are told), or null. The
    /// newest ending ends the chain. An earlier one ending while the newest goes on (signed out on its own) leaves the chain
    /// alone, <paramref name="goesOn"/>: only it is returned, so its sid no longer stands for the newest.
    /// </summary>
    public Chain? TakeChainOf(string recordId, Func<string, bool> stillLive, out bool goesOn)
    {
        ArgumentNullException.ThrowIfNull(stillLive);
        goesOn = false;
        lock (_gate)
        {
            if (!_byRecord.TryGetValue(recordId, out var key) || !_chains.TryGetValue(key, out var chain))
            {
                return null;
            }

            // The chain's newest sign-in goes on: only this one leaves it. (A password change that keeps a session is
            // TrimAccount's.) Ending the newest ends them all.
            if (chain.Members[^1].RecordId != recordId && stillLive(chain.Members[^1].RecordId))
            {
                goesOn = true;
                var leaving = chain.Members.Single(member => member.RecordId == recordId);
                Unindex(leaving);
                Put(chain with { Members = [.. chain.Members.Where(member => member.RecordId != recordId)] });
                Save();
                return chain with { Members = [leaving] };
            }

            Remove(chain);
            Save();
            return chain;
        }
    }

    /// <summary>Every session of an account was ended at once: its chains are dropped (the apps are told by account).</summary>
    /// <summary>Every session of the account ended: its chains go, and are returned so each app is told of each sid.</summary>
    public IReadOnlyList<Chain> DropAccount(string? accountSid, string? account)
    {
        lock (_gate)
        {
            var gone = _chains.Values.Where(chain => SamePerson(chain, accountSid ?? string.Empty, account ?? string.Empty)).ToList();
            foreach (var chain in gone)
            {
                Remove(chain);
            }

            if (gone.Count > 0)
            {
                Save();
            }

            return gone;
        }
    }

    private static bool SamePerson(Chain chain, string accountSid, string account) =>
        chain.AccountSid.Length > 0 && accountSid.Length > 0
            ? string.Equals(chain.AccountSid, accountSid, StringComparison.OrdinalIgnoreCase)
            : chain.Account.Length > 0 && string.Equals(chain.Account, account, StringComparison.OrdinalIgnoreCase);

    private static string Key(string browserId) =>
        Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes("ship.session-chain:" + browserId)));

    // Under the lock.
    private void Put(Chain chain)
    {
        if (_chains.TryGetValue(chain.Key, out var old))
        {
            foreach (var member in old.Members)
            {
                Unindex(member);
            }
        }

        _chains[chain.Key] = chain;
        foreach (var member in chain.Members)
        {
            _byRecord[member.RecordId] = chain.Key;
            _bySid[member.Sid] = chain.Key;
        }
    }

    private void Remove(Chain chain)
    {
        _chains.Remove(chain.Key);
        foreach (var member in chain.Members)
        {
            Unindex(member);
        }
    }

    private void Unindex(Member member)
    {
        _byRecord.Remove(member.RecordId);
        _bySid.Remove(member.Sid);
    }

    // Under the lock: expired chains go first; then, only when there's still no room for one more chain or member, the oldest,
    // never the chain signing in (ownKey).
    private void Prune(DateTimeOffset now, string? ownKey)
    {
        foreach (var old in _chains.Values.Where(chain => now - chain.LastSignIn > Lifetime && chain.Key != ownKey).ToList())
        {
            Remove(old);
        }

        // Room for one more member, and for one more chain unless this browser has one.
        var chainsAllowed = ownKey is null ? MaxChains - 1 : MaxChains;
        var members = _byRecord.Count;
        foreach (var oldest in _chains.Values.Where(chain => chain.Key != ownKey).OrderBy(chain => chain.LastSignIn).ToList())
        {
            if (_chains.Count <= chainsAllowed && members < MaxAllMembers)
            {
                break;
            }

            members -= oldest.Members.Count;
            Remove(oldest);
        }
    }

    // Whether the last save failed (what's in memory is newer than the file).
    private bool _unsaved;

    // Under the lock. False when it couldn't be written (what's in memory stays, and is written with the next save).
    private bool Save()
    {
        if (_path is null)
        {
            return true;
        }

        try
        {
            var content = JsonSerializer.SerializeToUtf8Bytes(_chains.Values.ToList());
            if (content.Length > MaxFileBytes)
            {
                throw new IOException($"The list of linked sign-ins would be {content.Length} bytes, more than the {MaxFileBytes} it can be read back with.");
            }

            StagedFile.Write(_path, content, PrivateFile.Create, PrivateFile.Secure);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogSaveFailed(_logger, ex, _path);
            _unsaved = true;
            NotCurrent(_path);
            return false;
        }

        _unsaved = false;
        // Saved: the file is current again. A marker that can't be removed only costs the links at the next start (safe), so
        // the save still counts, and the next one tries again.
        try
        {
            DeleteFile(StaleMarkerPath(_path));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogMarkerKept(_logger, ex, _path);
        }

        return true;
    }

    internal static string StaleMarkerPath(string path) => path + ".stale";

    // How a failed save removes the file (tests make it fail the same way on every system).
    internal Action<string> DeleteFile { get; init; } = File.Delete;

    // The file is older than what's in memory, and may link a sign-in that was ended since: a restart mustn't trust it. It's
    // removed, or when that fails too, marked as not current. (What's in memory is written again with the next save.)
    private void NotCurrent(string path)
    {
        try
        {
            DeleteFile(path);
            if (!File.Exists(path))
            {
                return;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }

        try
        {
            if (!File.Exists(StaleMarkerPath(path)))
            {
                PrivateFile.Create(StaleMarkerPath(path)).Dispose();
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogCantMarkStale(_logger, ex, path);
        }
    }

    [LoggerMessage(EventId = 8466, Level = LogLevel.Warning, Message = "The list of linked sign-ins, {Path}, isn't current (a save failed), so it's not read; apps whose sign-ins were linked sign in again.")]
    private static partial void LogStale(ILogger logger, string path);

    [LoggerMessage(EventId = 8468, Level = LogLevel.Warning, Message = "The list of linked sign-ins, {Path}, was saved, but its not-current marker couldn't be removed; the next start won't read it, and the next save tries again.")]
    private static partial void LogMarkerKept(ILogger logger, Exception exception, string path);

    [LoggerMessage(EventId = 8467, Level = LogLevel.Error, Message = "The list of linked sign-ins, {Path}, couldn't be saved, removed, or marked as not current; a restart may bring back links to ended sign-ins.")]
    private static partial void LogCantMarkStale(ILogger logger, Exception exception, string path);

    [LoggerMessage(EventId = 8462, Level = LogLevel.Warning, Message = "The list of linked sign-ins, {Path}, couldn't be read; earlier sign-ins in a browser are no longer linked to the newest one.")]
    private static partial void LogUnreadable(ILogger logger, Exception exception, string path);

    [LoggerMessage(EventId = 8463, Level = LogLevel.Warning, Message = "The list of linked sign-ins, {Path}, couldn't be saved.")]
    private static partial void LogSaveFailed(ILogger logger, Exception exception, string path);
}
