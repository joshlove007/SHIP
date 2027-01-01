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
    private const int MaxFileBytes = 4 * 1024 * 1024;

    private readonly string? _path;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, Entry> _accounts = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>One account: its SID and username as SHIP has them, its <c>sub</c>, and the apps.</summary>
    internal sealed record Entry(string Sid, string Account, string Subject, IReadOnlyList<string> Clients, DateTimeOffset LastSignIn);

    public OidcAccountApps(string? path, TimeProvider time, ILogger<OidcAccountApps> logger)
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
            if (new FileInfo(path).Length <= MaxFileBytes && JsonSerializer.Deserialize<List<Entry>>(File.ReadAllBytes(path)) is { } entries)
            {
                foreach (var entry in entries.Where(entry => entry is { Sid.Length: > 0, Subject.Length: > 0, Clients: not null }))
                {
                    _accounts[entry.Sid] = entry;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            LogUnreadable(_logger, ex, path);
        }
    }

    /// <summary>The account signed in to the app <paramref name="clientId"/> as <paramref name="subject"/>.</summary>
    public void Remember(string? sid, string? account, string subject, string clientId)
    {
        if (string.IsNullOrEmpty(sid) || string.IsNullOrEmpty(subject))
        {
            return;
        }

        var now = _time.GetUtcNow();
        lock (_gate)
        {
            var clients = _accounts.TryGetValue(sid, out var known) && known.Subject == subject ? known.Clients : [];
            _accounts[sid] = new Entry(sid, account ?? string.Empty, subject,
                [.. clients.Where(client => client != clientId).TakeLast(Ship.Portal.Auth.SessionActivity.MaxOidcClients - 1), clientId], now);
            Prune(now);
            Save();
        }
    }

    /// <summary>Takes (and forgets) what an account signed in to, by SID, or by username when the SID isn't known.</summary>
    public Entry? Take(string? sid, string? account)
    {
        lock (_gate)
        {
            Prune(_time.GetUtcNow());
            var entry = !string.IsNullOrEmpty(sid) && _accounts.TryGetValue(sid, out var bySid) ? bySid
                : string.IsNullOrEmpty(sid) && !string.IsNullOrEmpty(account)
                    ? _accounts.Values.FirstOrDefault(known => string.Equals(known.Account, account, StringComparison.OrdinalIgnoreCase))
                    : null;
            if (entry is null)
            {
                return null;
            }

            _accounts.Remove(entry.Sid);
            Save();
            return entry;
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

    private void Save()
    {
        if (_path is null)
        {
            return;
        }

        try
        {
            StagedFile.Write(_path, JsonSerializer.SerializeToUtf8Bytes(_accounts.Values.ToList()), PrivateFile.Create, PrivateFile.Secure);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogSaveFailed(_logger, ex, _path);
        }
    }

    [LoggerMessage(EventId = 8430, Level = LogLevel.Warning, Message = "The list of apps accounts signed in to, {Path}, couldn't be read; an account-wide sign-out only reaches apps through sessions still open.")]
    private static partial void LogUnreadable(ILogger logger, Exception exception, string path);

    [LoggerMessage(EventId = 8431, Level = LogLevel.Warning, Message = "The list of apps accounts signed in to, {Path}, couldn't be saved.")]
    private static partial void LogSaveFailed(ILogger logger, Exception exception, string path);
}
