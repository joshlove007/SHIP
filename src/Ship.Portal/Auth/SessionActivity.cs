using System.Buffers.Text;
using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Microsoft.Extensions.Logging.Abstractions;

namespace Ship.Portal.Auth;

/// <summary>
/// The portal's list of signed-in sessions: when each was last used (so the idle timeout holds whether the user is clicking
/// through pages over HTTP or working inside an open Blazor circuit, which sends no HTTP requests), and who, where and how,
/// for "Where you're signed in". Sessions are named by a hash of their id (<see cref="IdOf"/>), so neither memory nor the
/// file (<see cref="SessionStore"/>) holds anything that could be put in a cookie. Ending a session removes it; a session
/// the portal doesn't know is never active, and <see cref="Ended"/> tells open circuits at once.
/// </summary>
internal sealed partial class SessionActivity
{
    public static readonly TimeSpan IdleTimeout = TimeSpan.FromMinutes(30);

    /// <summary>The most sessions kept at once; past it the least recently used one is signed out.</summary>
    public const int MaxSessions = 2000;

    /// <summary>The most sessions one account keeps; signing in again past it signs out its least recently used one.</summary>
    public const int MaxPerAccount = 20;

    /// <summary>
    /// How long it's remembered that an account's sessions were all ended, so a sign-in that was under way then (waiting for an
    /// authenticator code, at most 10 minutes) can't finish afterwards. Longer than any sign-in takes.
    /// </summary>
    public static readonly TimeSpan EndedMarkLifetime = TimeSpan.FromHours(1);

    /// <summary>The most accounts remembered that way; past it the oldest go, and sign-ins started before them are refused.</summary>
    public const int MaxEndedMarks = 10_000;

    /// <summary>How often activity alone is written to the file. Activity lost in a restart only makes a session look idle sooner.</summary>
    private static readonly TimeSpan SaveActivityEvery = TimeSpan.FromMinutes(1);

    private readonly TimeProvider _timeProvider;
    private readonly SessionStore? _store;
    private readonly ILogger _logger;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, SessionRecord> _sessions = new(StringComparer.Ordinal);

    // The sid (OidcSessionIds.ForSessionRecord) of each session that signed in to an app, so session activity (C30) finds one
    // without hashing them all. An entry whose session is gone is dropped when next looked up, and all of them are re-made when
    // there are far more than sessions.
    private readonly Dictionary<string, string> _bySid = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _endedAt = new(StringComparer.Ordinal);
    private readonly HashSet<string> _signedOut = new(StringComparer.Ordinal);

    // Accounts whose sessions were all ended (a password change or reset, an admin, "Wasn't me") and that nobody has signed
    // in by clicking since, by EndedKey. Unlike _endedAt they don't lapse: the browser can come back any time.
    private readonly Dictionary<string, DateTimeOffset> _needClick = new(StringComparer.Ordinal);
    private DateTimeOffset _everythingEndedAt = DateTimeOffset.MinValue;
    private DateTimeOffset _lastSave;
    private bool _unsaved;

    // An app was added to a session's list and the save that carried it failed: the list on disk may be missing it. Apart from
    // _unsaved, which an ordinary LastSeen move sets too, so a repeat sign-in to an app that's already saved writes nothing.
    private bool _clientsUnsaved;

    // Sessions ended since the list was last saved: until a save works, every save is one after sessions ended.
    private bool _endedUnsaved;

    /// <summary>Sessions kept in memory only (tests).</summary>
    public SessionActivity(TimeProvider timeProvider)
        : this(timeProvider, null, NullLogger<SessionActivity>.Instance)
    {
    }

    public SessionActivity(TimeProvider timeProvider, SessionStore? store, ILogger<SessionActivity> logger)
    {
        _timeProvider = timeProvider;
        _store = store;
        _logger = logger;
        _lastSave = timeProvider.GetUtcNow();
        if (store is null)
        {
            return;
        }

        var now = timeProvider.GetUtcNow();
        try
        {
            var (sessions, ended, everythingEnded, needClick) = store.Load();
            foreach (var (key, at) in needClick)
            {
                _needClick[key] = at;
            }

            if (everythingEnded is { } all && now - all < EndedMarkLifetime)
            {
                _everythingEndedAt = all;
            }

            foreach (var session in sessions)
            {
                if (session is { Id.Length: > 0 } && IsLive(session, now))
                {
                    _sessions[session.Id] = session;
                    if (session.OidcClients is { Count: > 0 })
                    {
                        _bySid[Ship.Channel.OidcSessionIds.ForSessionRecord(session.Id)] = session.Id;
                    }
                }
            }

            foreach (var (key, at) in ended)
            {
                if (now - at < EndedMarkLifetime)
                {
                    _endedAt[key] = at;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            // Unknown sessions are never active, so starting empty signs everyone out: never more than that. Which accounts
            // were ended is unknown too, so no sign-in that started before now may finish.
            _everythingEndedAt = now;
            LogUnreadable(_logger, ex, store.Path);
        }
    }

    /// <summary>
    /// Raised after sessions ended (signed out, signed out elsewhere, after a password change), with their <see cref="IdOf"/>
    /// ids, so an open circuit of one of them can sign out right away. Handlers run on the caller's thread.
    /// </summary>
    public event Action<IReadOnlySet<string>>? Ended;

    /// <summary>
    /// Raised before <see cref="Ended"/> when Sign out on an open page ends its session, with the session's <see cref="IdOf"/>
    /// id and the page's <see cref="SignInRedirect.PageId"/>, so that page isn't sent to sign-in a second time. Handlers run
    /// on the caller's thread.
    /// </summary>
    public event Action<string, string>? SignedOut;

    /// <summary>
    /// Raised after sessions were ended by someone (signed out, signed out elsewhere, by an admin, after a password change or
    /// reset, "Wasn't me"), with their records as they were, so the apps they signed in to can be told (back-channel logout).
    /// Not for sessions that only went idle or expired, or that a newer one pushed out. When every session of an account but
    /// the one it was done from was ended (a password change), that one is named as kept, and this is raised even if no other
    /// session was open, so the earlier sign-ins linked to them (<see cref="SessionChains"/>) are ended too. Handlers run on the
    /// caller's thread.
    /// </summary>
    public event Action<IReadOnlyList<SessionRecord>, KeptSession?>? SessionsEnded;

    /// <summary>The session an account-wide end kept (an <see cref="IdOf"/> id), and whose account it is.</summary>
    public sealed record KeptSession(string RecordId, string? AccountSid, string? Account);

    /// <summary>The most apps one session's record keeps for back-channel logout.</summary>
    public const int MaxOidcClients = Ship.Broker.Core.Oidc.OidcClientsPolicy.MaxClients;

    /// <summary>
    /// Raised after every session of an account was ended at once (a password change or reset, an admin, "Wasn't me"), with
    /// the account's SID and username as given and whether the session it was done from was kept. Handlers run on the caller's
    /// thread.
    /// </summary>
    public event Action<string?, string?, bool>? AccountEnded;

    /// <summary>What <see cref="AddOidcClient"/> did.</summary>
    public enum OidcClientRecord
    {
        /// <summary>Recorded, and in the saved list, so the app is told when the session ends, also after a restart.</summary>
        Recorded,

        /// <summary>The session isn't live any more (it ended meanwhile).</summary>
        SessionEnded,

        /// <summary>The session list couldn't be saved, so after a restart nothing would tell the app.</summary>
        NotSaved,
    }

    /// <summary>
    /// Remembers that this session signed in to the app <paramref name="clientId"/> with "Sign in with SHIP", before the app gets
    /// its code. Anything but <see cref="OidcClientRecord.Recorded"/> means the app must not be signed in, since nothing would
    /// tell it when the session ended.
    /// </summary>
    public OidcClientRecord AddOidcClient(string? portalSessionId, string clientId)
    {
        ArgumentException.ThrowIfNullOrEmpty(clientId);
        if (string.IsNullOrEmpty(portalSessionId))
        {
            return OidcClientRecord.SessionEnded;
        }

        var id = IdOf(portalSessionId);
        var now = _timeProvider.GetUtcNow();
        lock (_gate)
        {
            if (!_sessions.TryGetValue(id, out var session) || !IsLive(session, now))
            {
                return OidcClientRecord.SessionEnded;
            }

            // Already there, and the list on disk is current: nothing to write. An earlier save that failed is tried again, since
            // the app may be on the list only in memory.
            if (session.OidcClients?.Contains(clientId, StringComparer.Ordinal) == true && !_clientsUnsaved)
            {
                return OidcClientRecord.Recorded;
            }

            if (session.OidcClients?.Contains(clientId, StringComparer.Ordinal) != true)
            {
                // As many as there can be apps, so none is forgotten; the cap only bounds a broken list.
                var clients = (session.OidcClients ?? []).TakeLast(MaxOidcClients - 1).Append(clientId).ToList();
                _sessions[id] = session with { OidcClients = clients };
                IndexSid(id);
            }

            // Written now: an app that isn't told when the session ends stays signed in. Kept in memory when the save fails, so
            // it's still told while SHIP runs.
            if (Save(now, removed: false))
            {
                return OidcClientRecord.Recorded;
            }

            _clientsUnsaved = true;
            return OidcClientRecord.NotSaved;
        }
    }

    /// <summary>
    /// Session activity (suite contract C30): the live session <paramref name="recordId"/> (an <see cref="IdOf"/> id) was used at
    /// <paramref name="at"/>, which the caller has already kept within the last few minutes. Moves only its idle timer, to the
    /// later of its last use and <paramref name="at"/>: never its sign-in time, never its absolute end, and never a session that
    /// has ended. Says whether it was live.
    /// </summary>
    public bool MoveIdle(string recordId, DateTimeOffset at)
    {
        var now = _timeProvider.GetUtcNow();
        lock (_gate)
        {
            if (!_sessions.TryGetValue(recordId, out var session) || !IsLive(session, now))
            {
                return false;
            }

            if (at > session.LastSeen)
            {
                _sessions[recordId] = session with { LastSeen = at > now ? now : at };
                _unsaved = true;
                if (now - _lastSave >= SaveActivityEvery)
                {
                    Save(now, removed: false);
                }
            }

            return true;
        }
    }

    /// <summary>
    /// The live session whose <c>sid</c> is <paramref name="sid"/> and that gave it to the app <paramref name="clientId"/>, as an
    /// <see cref="IdOf"/> id, or null. For sessions that signed in before sign-ins were linked (<see cref="SessionChains"/>).
    /// </summary>
    public string? LiveRecordFor(string sid, string clientId)
    {
        var now = _timeProvider.GetUtcNow();
        lock (_gate)
        {
            if (!_bySid.TryGetValue(sid, out var id))
            {
                return null;
            }

            if (!_sessions.TryGetValue(id, out var session))
            {
                _bySid.Remove(sid);
                return null;
            }

            return IsLive(session, now) && session.OidcClients?.Contains(clientId, StringComparer.Ordinal) == true ? id : null;
        }
    }

    // Under the lock.
    private void IndexSid(string id)
    {
        if (_bySid.Count > 2 * MaxSessions)
        {
            _bySid.Clear();
            foreach (var session in _sessions.Values.Where(session => session.OidcClients is { Count: > 0 }))
            {
                _bySid[Ship.Channel.OidcSessionIds.ForSessionRecord(session.Id)] = session.Id;
            }
        }

        _bySid[Ship.Channel.OidcSessionIds.ForSessionRecord(id)] = id;
    }

    /// <summary>Whether the session <paramref name="recordId"/> (an <see cref="IdOf"/> id) is live.</summary>
    public bool IsLiveRecord(string recordId)
    {
        var now = _timeProvider.GetUtcNow();
        lock (_gate)
        {
            return _sessions.TryGetValue(recordId, out var session) && IsLive(session, now);
        }
    }

    /// <summary>
    /// Ends the session <paramref name="recordId"/> (an <see cref="IdOf"/> id) because another person signed in in its browser.
    /// With <paramref name="tellApps"/> false the caller tells its apps itself (the whole chain at once).
    /// </summary>
    public bool EndRecord(string recordId, bool tellApps) => Remove(recordId, tellApps);

    /// <summary>How a session is named in memory, in the file and on pages: a hash of its id, which can't be turned back into one.</summary>
    public static string IdOf(string portalSessionId) =>
        Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(portalSessionId)));

    /// <summary>How many sessions are live now (used within <see cref="IdleTimeout"/> and not expired), for the metrics.</summary>
    public int ActiveCount
    {
        get
        {
            var now = _timeProvider.GetUtcNow();
            lock (_gate)
            {
                return _sessions.Values.Count(session => IsLive(session, now));
            }
        }
    }

    /// <summary>True while the session was used within <see cref="IdleTimeout"/>, hasn't expired and hasn't been ended.</summary>
    /// <summary>Whether the session with this record id (<see cref="IdOf"/>) is known and live.</summary>
    public bool IsActiveRecord(string id)
    {
        lock (_gate)
        {
            return _sessions.TryGetValue(id, out var session) && IsLive(session, _timeProvider.GetUtcNow());
        }
    }

    public bool IsActive(string? portalSessionId)
    {
        if (string.IsNullOrEmpty(portalSessionId))
        {
            return false;
        }

        lock (_gate)
        {
            return _sessions.TryGetValue(IdOf(portalSessionId), out var session) && IsLive(session, _timeProvider.GetUtcNow());
        }
    }

    /// <summary>
    /// Starts tracking a session that just signed in. False, and nothing tracked, when the account's sessions were all ended
    /// (a password change or reset, an admin, "Wasn't me") since the sign-in started (<see cref="SessionDetails.ProvedAt"/>),
    /// or at any time before a silent sign-in (<see cref="NeedsClick"/>).
    /// </summary>
    public bool Start(string portalSessionId, SessionDetails? details = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(portalSessionId);
        var now = _timeProvider.GetUtcNow();
        var id = IdOf(portalSessionId);
        var ended = new HashSet<string>(StringComparer.Ordinal);
        lock (_gate)
        {
            Prune(now, ended);
            if (details?.ProvedAt is { } proved && EndedSince(details, proved))
            {
                return false;
            }

            if (details is { Silent: true } && NeedsClickLocked(details.Sid, details.Account))
            {
                return false;
            }

            if (details is { Silent: false })
            {
                // Signed in by clicking: silent sign-in may open the account again.
                if (details.Sid.Length > 0)
                {
                    _needClick.Remove(EndedKey(details.Sid, null));
                }

                if (details.Account.Length > 0)
                {
                    _needClick.Remove(EndedKey(null, details.Account));
                }
            }

            var session = new SessionRecord(
                id, details?.Sid ?? string.Empty, details?.Account ?? string.Empty, details?.Device ?? "Unknown browser", details?.Address,
                details?.Method ?? SignInMethods.Password, now, now, details?.ExpiresAt ?? DateTimeOffset.MaxValue);
            if (session.Sid.Length > 0)
            {
                var own = _sessions.Values.Where(other => SameAccount(other, session.Sid, null)).OrderBy(other => other.LastSeen).ToList();
                foreach (var oldest in own.Take(Math.Max(0, own.Count - MaxPerAccount + 1)))
                {
                    _sessions.Remove(oldest.Id);
                    ended.Add(oldest.Id);
                    LogTooMany(_logger, oldest.Account, MaxPerAccount);
                }
            }

            if (_sessions.Count >= MaxSessions)
            {
                foreach (var oldest in _sessions.Values.OrderBy(other => other.LastSeen).Take(_sessions.Count - MaxSessions + 1).ToList())
                {
                    _sessions.Remove(oldest.Id);
                    ended.Add(oldest.Id);
                }
            }

            _sessions[id] = session;
            Save(now, removed: ended.Count > 0);
        }

        Notify(ended);
        return true;
    }

    /// <summary>Records activity on a known, live session. Unknown or ended sessions are left alone.</summary>
    public void Touch(string? portalSessionId)
    {
        if (string.IsNullOrEmpty(portalSessionId))
        {
            return;
        }

        var now = _timeProvider.GetUtcNow();
        var id = IdOf(portalSessionId);
        lock (_gate)
        {
            if (!_sessions.TryGetValue(id, out var session) || !IsLive(session, now))
            {
                return;
            }

            _sessions[id] = session with { LastSeen = now };
            _unsaved = true;
            if (now - _lastSave >= SaveActivityEvery)
            {
                Save(now, removed: false);
            }
        }
    }

    /// <summary>
    /// Whether someone ended this session (signed out, a password reset, an admin), rather than it going idle or expiring.
    /// Remembered until the portal restarts.
    /// </summary>
    public bool WasSignedOut(string? portalSessionId)
    {
        if (string.IsNullOrEmpty(portalSessionId))
        {
            return false;
        }

        lock (_gate)
        {
            return _signedOut.Contains(IdOf(portalSessionId));
        }
    }

    // Under the lock. Only a convenience hangs on it (silent sign-in), so starting over when full is fine.
    private void RememberSignedOut(string id)
    {
        if (_signedOut.Count >= MaxEndedMarks)
        {
            _signedOut.Clear();
        }

        _signedOut.Add(id);
    }

    /// <summary>Ends this browser's session (signing out, or the broker rejecting its ticket).</summary>
    /// <param name="fromPage">
    /// For Sign out, the <see cref="SignInRedirect.PageId"/> of the open page whose button it was, when the form sent one.
    /// </param>
    /// <param name="tellApps">
    /// Whether the apps the session signed in to are told (<see cref="SessionsEnded"/>): not for a session the broker turned
    /// down, which may only have run out.
    /// </param>
    public void End(string? portalSessionId, string? fromPage = null, bool tellApps = true)
    {
        if (string.IsNullOrEmpty(portalSessionId))
        {
            return;
        }

        var id = IdOf(portalSessionId);
        if (!string.IsNullOrEmpty(fromPage))
        {
            SignedOut?.Invoke(id, fromPage);
        }

        Remove(id, tellApps);
    }

    /// <summary>The account's live sessions, most recently used first.</summary>
    public IReadOnlyList<SessionRecord> ListFor(string? sid)
    {
        if (string.IsNullOrEmpty(sid))
        {
            return [];
        }

        var now = _timeProvider.GetUtcNow();
        lock (_gate)
        {
            return [.. _sessions.Values.Where(session => SameAccount(session, sid, null) && IsLive(session, now)).OrderByDescending(session => session.LastSeen)];
        }
    }

    /// <summary>Ends the session <paramref name="id"/> (an <see cref="IdOf"/> id), only if it belongs to <paramref name="sid"/>.</summary>
    public bool EndOne(string? sid, string? id)
    {
        if (string.IsNullOrEmpty(sid) || string.IsNullOrEmpty(id))
        {
            return false;
        }

        lock (_gate)
        {
            if (!_sessions.TryGetValue(id, out var session) || !SameAccount(session, sid, null))
            {
                return false;
            }
        }

        // Signed out of it on purpose: its apps are told even if it had gone idle (an earlier sign-in of a chain usually has),
        // so it leaves its chain and its sid no longer moves the newest session.
        return Remove(id, tellApps: true, evenIfIdle: true);
    }

    /// <summary>
    /// Ends every session of the account (by SID, or by username when the SID isn't known), except <paramref name="keepPortalSessionId"/>'s.
    /// Returns how many ended.
    /// </summary>
    public int EndAll(string? sid, string? account, string? keepPortalSessionId)
    {
        if (string.IsNullOrEmpty(sid) && string.IsNullOrEmpty(account))
        {
            return 0;
        }

        var keep = string.IsNullOrEmpty(keepPortalSessionId) ? null : IdOf(keepPortalSessionId);
        var ended = new HashSet<string>(StringComparer.Ordinal);
        var records = new List<SessionRecord>();
        lock (_gate)
        {
            // Read under the lock, so of two at once the later time is the one kept.
            var now = _timeProvider.GetUtcNow();
            foreach (var session in _sessions.Values.Where(session => session.Id != keep && SameAccount(session, sid, account)).ToList())
            {
                _sessions.Remove(session.Id);
                ended.Add(session.Id);
                records.Add(session);
                RememberSignedOut(session.Id);
            }

            // Sign-ins to the account that are still under way can't finish now, even with nothing to end yet.
            MarkEnded(EndedKey(sid, account), now);
            MarkNeedsClick(EndedKey(sid, account), now);
            Save(now, removed: true);
        }

        Notify(ended);
        if (keep is not null)
        {
            SessionsEnded?.Invoke(records, new KeptSession(keep, sid, account));
        }
        else
        {
            NotifyEnded(records);
        }

        AccountEnded?.Invoke(sid, account, keep is not null);
        return ended.Count;
    }

    private bool Remove(string id, bool tellApps, bool evenIfIdle = false)
    {
        SessionRecord? record;
        bool live;
        lock (_gate)
        {
            if (!_sessions.Remove(id, out record))
            {
                return false;
            }

            // A session that had already gone idle or expired ended on its own: its apps aren't told now either, unless it's
            // ended on purpose (evenIfIdle).
            live = IsLive(record, _timeProvider.GetUtcNow()) || evenIfIdle;
            RememberSignedOut(id);
            Save(_timeProvider.GetUtcNow(), removed: true);
        }

        Notify(new HashSet<string>(StringComparer.Ordinal) { id });
        if (tellApps && live)
        {
            NotifyEnded([record]);
        }
        return true;
    }

    private void NotifyEnded(List<SessionRecord> records)
    {
        if (records.Count > 0)
        {
            SessionsEnded?.Invoke(records, null);
        }
    }

    /// <summary>
    /// Whether the account's sessions were all ended at or after <paramref name="proved"/> (or the portal can't tell), so a
    /// sign-in that started then must not go on.
    /// </summary>
    public bool EndedSince(string sid, string account, DateTimeOffset proved)
    {
        lock (_gate)
        {
            return EndedSince(new SessionDetails(sid, account, string.Empty, null, string.Empty, DateTimeOffset.MaxValue), proved);
        }
    }

    /// <summary>
    /// Whether the account's sessions were all ended and nobody has signed it in by clicking since, so no silent sign-in may.
    /// </summary>
    public bool NeedsClick(string sid, string account)
    {
        lock (_gate)
        {
            return NeedsClickLocked(sid, account);
        }
    }

    private bool NeedsClickLocked(string sid, string account) =>
        (sid.Length > 0 && _needClick.ContainsKey(EndedKey(sid, null))) ||
        (account.Length > 0 && _needClick.ContainsKey(EndedKey(null, account)));

    // Under the lock. Bounded far above the accounts a directory SHIP serves has; past it the oldest goes.
    private void MarkNeedsClick(string key, DateTimeOffset now)
    {
        _needClick[key] = now;
        if (_needClick.Count > MaxEndedMarks)
        {
            _needClick.Remove(_needClick.MinBy(mark => mark.Value).Key);
        }
    }

    private static string EndedKey(string? sid, string? account) =>
        !string.IsNullOrEmpty(sid) ? "sid:" + sid.ToUpperInvariant() : "name:" + account!.ToLowerInvariant();

    // Under the lock.
    private bool EndedSince(SessionDetails details, DateTimeOffset proved) =>
        proved <= _everythingEndedAt ||
        (details.Sid.Length > 0 && _endedAt.TryGetValue(EndedKey(details.Sid, null), out var bySid) && proved <= bySid) ||
        (details.Account.Length > 0 && _endedAt.TryGetValue(EndedKey(null, details.Account), out var byName) && proved <= byName);

    // Under the lock. Past the limit the oldest marks go, and everything started before them counts as ended: never laxer.
    private void MarkEnded(string key, DateTimeOffset now)
    {
        _endedAt[key] = _endedAt.TryGetValue(key, out var existing) && existing > now ? existing : now;
        if (_endedAt.Count > MaxEndedMarks)
        {
            foreach (var (oldest, at) in _endedAt.OrderBy(mark => mark.Value).Take(_endedAt.Count - MaxEndedMarks).ToList())
            {
                _endedAt.Remove(oldest);
                _everythingEndedAt = at > _everythingEndedAt ? at : _everythingEndedAt;
            }
        }
    }

    private static bool IsLive(SessionRecord session, DateTimeOffset now) => now - session.LastSeen < IdleTimeout && now < session.ExpiresAt;

    private static bool SameAccount(SessionRecord session, string? sid, string? account) =>
        !string.IsNullOrEmpty(sid)
            ? string.Equals(session.Sid, sid, StringComparison.OrdinalIgnoreCase)
            : !string.IsNullOrEmpty(account) && string.Equals(session.Account, account, StringComparison.OrdinalIgnoreCase);

    private void Prune(DateTimeOffset now, HashSet<string> ended)
    {
        foreach (var key in _endedAt.Where(mark => now - mark.Value >= EndedMarkLifetime).Select(mark => mark.Key).ToList())
        {
            _endedAt.Remove(key);
        }

        foreach (var session in _sessions.Values.Where(session => !IsLive(session, now)).ToList())
        {
            _sessions.Remove(session.Id);
            ended.Add(session.Id);
        }
    }

    // Under the lock. When a save fails after sessions ended, a marker of its own tells the next start to ignore the file (and
    // refuse sign-ins that were under way), or else the file is removed, so a restart can't bring those sessions back. Either
    // way the next save tries again.
    // True when the list is in the file now (or there's no file).
    private bool Save(DateTimeOffset now, bool removed)
    {
        _lastSave = now;
        if (_store is null)
        {
            return true;
        }

        removed |= _endedUnsaved;
        try
        {
            _store.Save([.. _sessions.Values], _endedAt, now - _everythingEndedAt < EndedMarkLifetime ? _everythingEndedAt : null, _needClick);
            _unsaved = false;
            _endedUnsaved = false;
            _clientsUnsaved = false;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogSaveFailed(_logger, ex, _store.Path);
            _unsaved = true;
            if (removed)
            {
                _endedUnsaved = true;
                KeepEndedOut(_store);
            }

            return false;
        }
    }

    // Under the lock, after a save that followed ended sessions failed.
    private void KeepEndedOut(SessionStore store)
    {
        try
        {
            store.MarkEnded();
            return;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Removing the file works as well, only without remembering whose sign-ins under way to refuse.
        }

        try
        {
            store.Delete();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogEndedMayComeBack(_logger, ex, store.Path);
        }
    }

    /// <summary>Writes activity not saved yet (on shutdown).</summary>
    public void Flush()
    {
        lock (_gate)
        {
            if (_unsaved)
            {
                Save(_timeProvider.GetUtcNow(), removed: false);
            }
        }
    }

    private void Notify(HashSet<string> ended)
    {
        if (ended.Count > 0)
        {
            Ended?.Invoke(ended);
        }
    }

    [LoggerMessage(EventId = 5217, Level = LogLevel.Warning, Message = "The session list {Path} couldn't be read or can't be trusted, so everyone signs in again.")]
    private static partial void LogUnreadable(ILogger logger, Exception exception, string path);

    [LoggerMessage(EventId = 5218, Level = LogLevel.Error, Message = "The session list {Path} couldn't be saved.")]
    private static partial void LogSaveFailed(ILogger logger, Exception exception, string path);

    [LoggerMessage(EventId = 5219, Level = LogLevel.Information, Message = "An older session of {Account} was signed out: an account keeps at most {Max} sessions.")]
    private static partial void LogTooMany(ILogger logger, string account, int max);

    [LoggerMessage(EventId = 5221, Level = LogLevel.Critical, Message = "The session list {Path} couldn't be saved, marked out of date or removed after sessions ended. If the portal restarts before a save works, those sessions could come back: fix the data folder's permissions or space.")]
    private static partial void LogEndedMayComeBack(ILogger logger, Exception exception, string path);
}
internal static class ShipSession
{
    /// <summary>The broker ticket hasn't expired and the session is neither idle nor ended.</summary>
    public static bool IsActive(ClaimsPrincipal user, SessionActivity activity, TimeProvider timeProvider)
    {
        if (user.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        var expires = user.FindFirstValue(ShipClaims.TicketExpires);
        return long.TryParse(expires, CultureInfo.InvariantCulture, out var seconds) &&
               DateTimeOffset.FromUnixTimeSeconds(seconds) > timeProvider.GetUtcNow() &&
               activity.IsActive(user.FindFirstValue(ShipClaims.PortalSession));
    }
}

/// <summary>
/// Re-checks an open circuit's user every minute and signs it out once the session is idle, ended or expired, and at once
/// when the session is ended from somewhere else (signed out on another device, a password change, an admin).
/// </summary>
internal sealed class ShipAuthenticationStateProvider : RevalidatingServerAuthenticationStateProvider
{
    private readonly SessionActivity _activity;
    private readonly TimeProvider _timeProvider;
    private readonly SignInRedirect? _redirect;
    private Task<AuthenticationState>? _state;

    public ShipAuthenticationStateProvider(ILoggerFactory loggerFactory, SessionActivity activity, TimeProvider timeProvider, SignInRedirect? redirect = null)
        : base(loggerFactory)
    {
        _activity = activity;
        _timeProvider = timeProvider;
        _redirect = redirect;
        AuthenticationStateChanged += OnAuthenticationStateChanged;
        activity.Ended += OnSessionsEnded;
        activity.SignedOut += OnSignedOut;
    }

    protected override TimeSpan RevalidationInterval => TimeSpan.FromMinutes(1);

    protected override Task<bool> ValidateAuthenticationStateAsync(AuthenticationState authenticationState, CancellationToken cancellationToken) =>
        Task.FromResult(ShipSession.IsActive(authenticationState.User, _activity, _timeProvider));

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _activity.Ended -= OnSessionsEnded;
            _activity.SignedOut -= OnSignedOut;
            AuthenticationStateChanged -= OnAuthenticationStateChanged;
        }

        base.Dispose(disposing);
    }

    private void OnAuthenticationStateChanged(Task<AuthenticationState> state) => _state = state;

    // Before the circuit has a user there's nothing to sign out; its first check finds the session gone.
    private string? SessionId =>
        _state is { IsCompletedSuccessfully: true } current && current.Result.User.FindFirstValue(ShipClaims.PortalSession) is { Length: > 0 } session
            ? SessionActivity.IdOf(session)
            : null;

    private void OnSessionsEnded(IReadOnlySet<string> ended)
    {
        if (SessionId is { } id && ended.Contains(id))
        {
            SetAuthenticationState(Task.FromResult(new AuthenticationState(new ClaimsPrincipal(new ClaimsIdentity()))));
        }
    }

    // This page's own Sign out button: the form post already sends it to the sign-in page.
    private void OnSignedOut(string id, string page)
    {
        if (_redirect is { } redirect && string.Equals(page, redirect.PageId, StringComparison.Ordinal) && SessionId == id)
        {
            redirect.MarkSignedOutHere();
        }
    }
}

/// <summary>
/// Counts clicks, typing and navigation inside an open circuit as activity for the idle timeout, and ignores all further
/// input from a circuit whose session has ended (signed out elsewhere, after a password reset, by an admin, idle or expired).
/// Its pages still hold the user's broker ticket, so a client that ignores the redirect to sign-in must not keep using them.
/// </summary>
internal sealed class SessionActivityCircuitHandler(AuthenticationStateProvider authentication, SessionActivity activity, TimeProvider timeProvider) : CircuitHandler, IDisposable
{
    private static readonly TimeSpan TouchInterval = TimeSpan.FromSeconds(30);
    private DateTimeOffset _lastTouch = DateTimeOffset.MinValue;
    private Task<AuthenticationState>? _state;
    private ClaimsPrincipal? _owner;

    public override Task OnCircuitOpenedAsync(Circuit circuit, CancellationToken cancellationToken)
    {
        authentication.AuthenticationStateChanged += OnAuthenticationStateChanged;
        OnAuthenticationStateChanged(authentication.GetAuthenticationStateAsync());
        return Task.CompletedTask;
    }

    public override Func<CircuitInboundActivityContext, Task> CreateInboundActivityHandler(Func<CircuitInboundActivityContext, Task> next) =>
        async context =>
        {
            var current = _state is { } state ? (await state).User : null;
            Remember(current);
            if (_owner is { } owner)
            {
                if (current?.Identity?.IsAuthenticated != true || !ShipSession.IsActive(owner, activity, timeProvider))
                {
                    return;
                }

                var now = timeProvider.GetUtcNow();
                if (now - _lastTouch >= TouchInterval)
                {
                    _lastTouch = now;
                    activity.Touch(owner.FindFirstValue(ShipClaims.PortalSession));
                }
            }

            await next(context);
        };

    public void Dispose() => authentication.AuthenticationStateChanged -= OnAuthenticationStateChanged;

    // Every state the circuit gets is looked at, not only the one it was opened with: the first signed-in user it sees is
    // the one checked from then on, even after the state turns anonymous.
    private void OnAuthenticationStateChanged(Task<AuthenticationState> state)
    {
        _state = state;
        if (state.IsCompleted)
        {
            Remember(state.IsCompletedSuccessfully ? state.Result.User : null);
        }
        else
        {
            _ = state.ContinueWith(
                done => Remember(done.IsCompletedSuccessfully ? done.Result.User : null),
                CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }
    }

    private void Remember(ClaimsPrincipal? user)
    {
        if (user is { Identity.IsAuthenticated: true })
        {
            Interlocked.CompareExchange(ref _owner, user, null);
        }
    }
}
