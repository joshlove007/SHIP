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

    /// <summary>The most sessions one chain keeps; past it the oldest go, with their <c>sid</c>s.</summary>
    public const int MaxMembers = 100;

    private const int MaxChains = 5000;
    private const int MaxFileBytes = 8 * 1024 * 1024;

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
        public string Sid => OidcSessionIds.ForSessionRecord(RecordId);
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

        try
        {
            if (new FileInfo(path).Length <= MaxFileBytes && JsonSerializer.Deserialize<List<Chain>>(File.ReadAllBytes(path)) is { } chains)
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
            Prune(now);
            Chain? ended = null;
            if (browserId is { Length: > 0 and <= 64 } && _chains.TryGetValue(Key(browserId), out var chain))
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
                    return new Linked(browserId, null);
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

    /// <summary>The session <paramref name="recordId"/> gave its <c>sid</c> to the app <paramref name="clientId"/>.</summary>
    public void AddClient(string recordId, string clientId)
    {
        lock (_gate)
        {
            if (!_byRecord.TryGetValue(recordId, out var key) || !_chains.TryGetValue(key, out var chain))
            {
                return;
            }

            var members = chain.Members.Select(member => member.RecordId == recordId && !member.Clients.Contains(clientId, StringComparer.Ordinal)
                ? member with { Clients = [.. member.Clients.TakeLast(SessionActivity.MaxOidcClients - 1), clientId] }
                : member).ToList();
            Put(chain with { Members = members });
            Save();
        }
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

    /// <summary>Whether <paramref name="sid"/> is in a chain (then only the chain decides what it stands for).</summary>
    public bool Knows(string sid)
    {
        lock (_gate)
        {
            return _bySid.ContainsKey(sid);
        }
    }

    /// <summary>The session <paramref name="recordId"/> really ended: its chain is taken out and returned, or null.</summary>
    public Chain? TakeChainOf(string recordId, Func<string, bool> stillLive)
    {
        ArgumentNullException.ThrowIfNull(stillLive);
        lock (_gate)
        {
            if (!_byRecord.TryGetValue(recordId, out var key) || !_chains.TryGetValue(key, out var chain))
            {
                return null;
            }

            // The chain's newest sign-in goes on (a password change keeps the session it was made from, or an earlier one was
            // ended on its own): only this one leaves, and its apps are told of it alone. Ending the newest ends them all.
            if (chain.Members[^1].RecordId != recordId && stillLive(chain.Members[^1].RecordId))
            {
                foreach (var member in chain.Members.Where(member => member.RecordId == recordId))
                {
                    Unindex(member);
                }

                _chains[key] = chain with { Members = [.. chain.Members.Where(member => member.RecordId != recordId)] };
                Save();
                return null;
            }

            Remove(chain);
            Save();
            return chain;
        }
    }

    /// <summary>Every session of an account was ended at once: its chains are dropped (the apps are told by account).</summary>
    public void DropAccount(string? accountSid, string? account)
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

    private void Prune(DateTimeOffset now)
    {
        foreach (var old in _chains.Values.Where(chain => now - chain.LastSignIn > Lifetime).ToList())
        {
            Remove(old);
        }

        foreach (var oldest in _chains.Values.OrderBy(chain => chain.LastSignIn).Take(Math.Max(0, _chains.Count - MaxChains + 1)).ToList())
        {
            Remove(oldest);
        }
    }

    private void Save()
    {
        if (_path is null)
        {
            return;
        }

        try
        {
            StagedFile.Write(_path, JsonSerializer.SerializeToUtf8Bytes(_chains.Values.ToList()), PrivateFile.Create, PrivateFile.Secure);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogSaveFailed(_logger, ex, _path);
        }
    }

    [LoggerMessage(EventId = 8462, Level = LogLevel.Warning, Message = "The list of linked sign-ins, {Path}, couldn't be read; earlier sign-ins in a browser are no longer linked to the newest one.")]
    private static partial void LogUnreadable(ILogger logger, Exception exception, string path);

    [LoggerMessage(EventId = 8463, Level = LogLevel.Warning, Message = "The list of linked sign-ins, {Path}, couldn't be saved.")]
    private static partial void LogSaveFailed(ILogger logger, Exception exception, string path);
}
