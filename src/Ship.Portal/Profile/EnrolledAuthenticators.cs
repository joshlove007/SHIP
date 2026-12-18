using System.Buffers.Text;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Ship.Broker.Core;
using Ship.Channel;
using Ship.Portal.Auth;

namespace Ship.Portal.Profile;

/// <summary>
/// The accounts this portal has seen with an authenticator app: added once the broker confirmed one was set up (or used),
/// removed once it confirmed one was removed or reset. Kept in <c>authenticators.json</c> in the config folder, apart from
/// where the broker keeps the authenticators themselves, so it survives losing those (a rebuilt DC, a data folder the
/// broker discarded, or /config/keys in direct LDAP mode). Each sign-in names the accounts here that the typed name could
/// be; the broker refuses an account it has no authenticator for when it's one of them, rather than letting it in with
/// just a password. It holds no secrets, and it can only make sign-in stricter: a wrong entry means a refusal, never a way in.
/// </summary>
internal sealed partial class EnrolledAuthenticators
{
    public const string FileName = "authenticators.json";

    /// <summary>The most accounts one sign-in names (the broker refuses more).</summary>
    public const int MaxCandidates = PasswordSignInRequest.MaxEnrolledSids;

    private readonly string _path;
    private readonly Lock _gate = new();
    private readonly ILogger<EnrolledAuthenticators> _logger;
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);

    public EnrolledAuthenticators(string dataPath, ILogger<EnrolledAuthenticators> logger)
    {
        _path = Path.Combine(dataPath, FileName);
        _logger = logger;
        try
        {
            if (File.Exists(_path) && JsonSerializer.Deserialize<List<Entry>>(File.ReadAllBytes(_path), ChannelProtocol.JsonOptions) is { } entries)
            {
                foreach (var entry in entries.Where(entry => entry is { Sid.Length: > 0 }))
                {
                    _entries[entry.Sid] = entry;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            LogUnreadable(_logger, _path, ex.Message);
            try
            {
                // Kept for an admin to look at, rather than overwritten by the next change.
                File.Move(_path, $"{_path}.unreadable", overwrite: true);
            }
            catch (Exception move) when (move is IOException or UnauthorizedAccessException)
            {
                // Already reported as unreadable.
            }
        }
    }

    /// <summary>The broker confirmed this account has an authenticator.</summary>
    public void Enrolled(string sid, string samAccountName, string userPrincipalName)
    {
        lock (_gate)
        {
            var entry = new Entry(sid, samAccountName, userPrincipalName);
            if (_entries.TryGetValue(sid, out var existing) && existing == entry)
            {
                return;
            }

            _entries[sid] = entry;
            Save();
        }
    }

    public void Enrolled(AccountSummary account)
    {
        ArgumentNullException.ThrowIfNull(account);
        Enrolled(account.Sid, account.SamAccountName, account.UserPrincipalName);
    }

    public void Enrolled(ClaimsPrincipal user)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (user.FindFirstValue(ClaimTypes.PrimarySid) is { Length: > 0 } sid)
        {
            Enrolled(sid, user.Identity?.Name ?? string.Empty, user.FindFirstValue(ShipClaims.UserPrincipalName) ?? string.Empty);
        }
    }

    /// <summary>Whether this portal saw the account with an authenticator (and saw no removal or reset since).</summary>
    public bool Contains(string sid)
    {
        lock (_gate)
        {
            return _entries.ContainsKey(sid);
        }
    }

    /// <summary>The broker confirmed this account's authenticator was removed (by the user, or reset by an admin).</summary>
    public void Removed(string sid)
    {
        lock (_gate)
        {
            if (_entries.Remove(sid))
            {
                Save();
            }
        }
    }

    public void Removed(ClaimsPrincipal user)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (user.FindFirstValue(ClaimTypes.PrimarySid) is { Length: > 0 } sid)
        {
            Removed(sid);
        }
    }

    /// <summary>
    /// The accounts with an authenticator that <paramref name="username"/> could be: by user principal name, by login name,
    /// or by the login name in front of an @ or after a backslash (the broker matches more forms; any it might pick is here).
    /// </summary>
    public IReadOnlyList<string> CandidatesFor(string? username)
    {
        var typed = username?.Trim() ?? string.Empty;
        if (typed.Length == 0)
        {
            return [];
        }

        var at = typed.LastIndexOf('@');
        var slash = typed.IndexOf('\\', StringComparison.Ordinal);
        var login = at > 0 ? typed[..at] : slash >= 0 ? typed[(slash + 1)..] : typed;
        lock (_gate)
        {
            return [.. _entries.Values
                .Where(entry => string.Equals(entry.Upn, typed, StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(entry.Sam, typed, StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(entry.Sam, login, StringComparison.OrdinalIgnoreCase))
                .Select(entry => entry.Sid)
                .Take(MaxCandidates)];
        }
    }

    /// <summary>
    /// The accounts with an authenticator that a Microsoft sign-in could be: by the token's on-premises SID or its user
    /// principal name. Read from the token without checking it (the broker does); a forged token can only add refusals.
    /// </summary>
    public IReadOnlyList<string> CandidatesForToken(string? idToken)
    {
        if (idToken?.Split('.') is not [_, var payload, _] || payload.Length > 64 * 1024)
        {
            return [];
        }

        string? sid = null;
        var names = new List<string>();
        try
        {
            using var claims = JsonDocument.Parse(Base64Url.DecodeFromChars(payload));
            foreach (var name in new[] { "onprem_sid", "upn", "preferred_username", "unique_name" })
            {
                if (claims.RootElement.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String && value.GetString() is { Length: > 0 } text)
                {
                    if (name == "onprem_sid")
                    {
                        sid = text;
                    }
                    else
                    {
                        names.Add(text);
                    }
                }
            }
        }
        catch (Exception ex) when (ex is JsonException or FormatException)
        {
            return [];
        }

        lock (_gate)
        {
            return [.. _entries.Values
                .Where(entry => string.Equals(entry.Sid, sid, StringComparison.OrdinalIgnoreCase) ||
                                names.Any(name => string.Equals(entry.Upn, name, StringComparison.OrdinalIgnoreCase)))
                .Select(entry => entry.Sid)
                .Take(MaxCandidates)];
        }
    }

    private void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            StagedFile.Write(_path, Encoding.UTF8.GetBytes(JsonSerializer.Serialize(_entries.Values.OrderBy(entry => entry.Sid, StringComparer.Ordinal).ToList(), ChannelProtocol.JsonOptions)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Kept in memory either way; the next change tries again.
            LogNotSaved(_logger, _path, ex.Message);
        }
    }

    private sealed record Entry(string Sid, string Sam, string Upn);

    [LoggerMessage(EventId = 1223, Level = LogLevel.Error, Message = "{Path} can't be read ({Reason}), so this portal doesn't know who had an authenticator app; accounts whose authenticators were lost with the broker's data could sign in with just a password.")]
    private static partial void LogUnreadable(ILogger logger, string path, string reason);

    [LoggerMessage(EventId = 1224, Level = LogLevel.Warning, Message = "{Path} couldn't be saved ({Reason}); the change is kept in memory and saved with the next one.")]
    private static partial void LogNotSaved(ILogger logger, string path, string reason);
}
