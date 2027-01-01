using System.Text.Json;
using Ship.Broker.Core;
using Ship.Ldap;

namespace Ship.Portal.Oidc;

/// <summary>
/// Which apps each account signed in to with "Sign in with SHIP" lately, and who it is to them (<c>sub</c>), kept apart from
/// SHIP's own sessions: those idle out after 30 minutes, the app's own session usually lasts much longer. When every session
/// of an account is ended at once (a password change or reset, an admin, "Wasn't me"), those apps are told to end all of the
/// person's sessions (a back-channel logout token with <c>sub</c> alone). Kept for <see cref="Lifetime"/> after the last
/// sign-in to an app, in <c>oidc-apps.json</c> in the portal's data folder.
/// </summary>
internal sealed partial class OidcAccountApps
{
    public const string FileName = "oidc-apps.json";

    /// <summary>How long after its last sign-in to an app an account is remembered.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromDays(30);

    private const int MaxAccounts = 5000;
    internal const int DefaultMaxFileBytes = 4 * 1024 * 1024;

    private readonly int _maxFileBytes;
    private readonly string? _path;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, Entry> _accounts = new(StringComparer.OrdinalIgnoreCase);

    // Numbers every sign-in to an app, so a sign-out that finishes late never forgets a newer sign-in to the same app.
    private long _sequence;

    /// <summary>One sign-in to an app: the app, and which sign-in it was (<see cref="Forget"/> only forgets that one).</summary>
    internal sealed record App(string ClientId, long Sequence);

    /// <summary>One account: its SID and username as SHIP has them, its <c>sub</c>, and the apps.</summary>
    internal sealed record Entry(string Sid, string Account, string Subject, IReadOnlyList<App> Apps, DateTimeOffset LastSignIn)
    {
        [System.Text.Json.Serialization.JsonIgnore]
        public IReadOnlyList<string> Clients => [.. Apps.Select(app => app.ClientId)];
    }

    public OidcAccountApps(string? path, TimeProvider time, ILogger<OidcAccountApps> logger, int maxFileBytes = DefaultMaxFileBytes)
    {
        _maxFileBytes = maxFileBytes;
        _path = path;
        _time = time;
        _logger = logger;
        if (path is null || !File.Exists(path))
        {
            return;
        }

        try
        {
            if (new FileInfo(path).Length <= _maxFileBytes && JsonSerializer.Deserialize<List<Entry>>(File.ReadAllBytes(path)) is { } entries)
            {
                foreach (var entry in entries.Where(entry => entry is { Sid.Length: > 0, Subject.Length: > 0, Apps: not null }))
                {
                    _accounts[entry.Sid] = entry;
                    _sequence = Math.Max(_sequence, entry.Apps.Select(app => app.Sequence).DefaultIfEmpty().Max());
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            LogUnreadable(_logger, ex, path);
        }
    }

    /// <summary>Where the list is kept; null for none.</summary>
    internal string? Path => _path;

    /// <summary>
    /// The account signed in to the app <paramref name="clientId"/> as <paramref name="subject"/>. False when the list couldn't
    /// be saved with it: then the app mustn't be signed in, since after a restart an account-wide end couldn't reach it. True
    /// with nothing to keep (no SID from an older broker).
    /// </summary>
    public bool Remember(string? sid, string? account, string subject, string clientId)
    {
        if (string.IsNullOrEmpty(sid) || string.IsNullOrEmpty(subject))
        {
            return true;
        }

        var now = _time.GetUtcNow();
        lock (_gate)
        {
            var apps = _accounts.TryGetValue(sid, out var known) && known.Subject == subject ? known.Apps : [];
            _accounts[sid] = new Entry(sid, account ?? string.Empty, subject,
                [.. apps.Where(app => app.ClientId != clientId).TakeLast(Ship.Portal.Auth.SessionActivity.MaxOidcClients - 1), new App(clientId, ++_sequence)], now);
            Prune(now);
            // Kept in memory when it fails, so an account-wide end still reaches the app while SHIP runs.
            return Save();
        }
    }

    /// <summary>
    /// What an account signed in to, by SID, or by username when the SID isn't known. Kept until each app has had its answer
    /// (<see cref="Forget"/>), so an app that couldn't be reached is tried again at the next account-wide end.
    /// </summary>
    public Entry? Find(string? sid, string? account)
    {
        lock (_gate)
        {
            Prune(_time.GetUtcNow());
            return !string.IsNullOrEmpty(sid) && _accounts.TryGetValue(sid, out var bySid) ? bySid
                : string.IsNullOrEmpty(sid) && !string.IsNullOrEmpty(account)
                    ? _accounts.Values.FirstOrDefault(known => string.Equals(known.Account, account, StringComparison.OrdinalIgnoreCase))
                    : null;
        }
    }

    /// <summary>
    /// The sign-in <paramref name="app"/> was told to end the account's sessions (or has nothing to tell): forgotten. A sign-in
    /// to the same app since then (another <see cref="App.Sequence"/>) is newer than what was sent, so it stays.
    /// </summary>
    public void Forget(string sid, string subject, App app)
    {
        ArgumentNullException.ThrowIfNull(app);
        lock (_gate)
        {
            if (!_accounts.TryGetValue(sid, out var entry) || entry.Subject != subject)
            {
                return;
            }

            var left = entry.Apps.Where(known => known != app).ToList();
            if (left.Count == entry.Apps.Count)
            {
                return;
            }

            if (left.Count == 0)
            {
                _accounts.Remove(sid);
            }
            else
            {
                _accounts[sid] = entry with { Apps = left };
            }

            Save();
        }
    }

    private void Prune(DateTimeOffset now)
    {
        foreach (var old in _accounts.Values.Where(entry => now - entry.LastSignIn > Lifetime).Select(entry => entry.Sid).ToList())
        {
            _accounts.Remove(old);
        }

        foreach (var oldest in _accounts.Values.OrderBy(entry => entry.LastSignIn).Take(Math.Max(0, _accounts.Count - MaxAccounts)).Select(entry => entry.Sid).ToList())
        {
            _accounts.Remove(oldest);
        }
    }

    // True when the list is in the file now (or there's no file).
    private bool Save()
    {
        if (_path is null)
        {
            return true;
        }

        try
        {
            // Never bigger than the file is read back: past the limit the accounts that signed in to an app longest ago go.
            var content = JsonSerializer.SerializeToUtf8Bytes(_accounts.Values.ToList());
            while (content.Length > _maxFileBytes && _accounts.Count > 0)
            {
                foreach (var oldest in _accounts.Values.OrderBy(entry => entry.LastSignIn).Take(Math.Max(1, _accounts.Count / 10)).Select(entry => entry.Sid).ToList())
                {
                    _accounts.Remove(oldest);
                }

                content = JsonSerializer.SerializeToUtf8Bytes(_accounts.Values.ToList());
            }

            StagedFile.Write(_path, content, PrivateFile.Create, PrivateFile.Secure);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogSaveFailed(_logger, ex, _path);
            return false;
        }
    }

    [LoggerMessage(EventId = 8430, Level = LogLevel.Warning, Message = "The list of apps accounts signed in to, {Path}, couldn't be read; an account-wide sign-out only reaches apps through sessions still open.")]
    private static partial void LogUnreadable(ILogger logger, Exception exception, string path);

    [LoggerMessage(EventId = 8431, Level = LogLevel.Warning, Message = "The list of apps accounts signed in to, {Path}, couldn't be saved.")]
    private static partial void LogSaveFailed(ILogger logger, Exception exception, string path);
}
