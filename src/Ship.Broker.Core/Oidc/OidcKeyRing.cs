using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Channel;

namespace Ship.Broker.Core.Oidc;

/// <summary>Why a signing key couldn't be used or changed, with the <see cref="OidcErrorCodes"/> value to answer with.</summary>
public sealed class OidcKeyException : Exception
{
    public OidcKeyException()
        : this(OidcErrorCodes.KeyUnavailable, "The signing key can't be used.")
    {
    }

    public OidcKeyException(string message)
        : this(OidcErrorCodes.KeyUnavailable, message)
    {
    }

    public OidcKeyException(string message, Exception innerException)
        : base(message, innerException) => ErrorCode = OidcErrorCodes.KeyUnavailable;

    public OidcKeyException(string errorCode, string message)
        : base(message) => ErrorCode = errorCode;

    public string ErrorCode { get; }
}

/// <summary>
/// The provider's signing keys (S4): the current key, which signs every token, an announced next key, and replaced keys still
/// published until the tokens they signed have expired. Each is an RSA key in <see cref="IOidcKeyStore"/> whose private half
/// can't be exported; this class only ever asks it to sign. A key's <c>kid</c> is its RFC 7638 thumbprint.
/// </summary>
/// <remarks>
/// The first key is made the first time the provider needs one, and every later start uses it again. Rotation takes two
/// steps an admin starts in Settings: <see cref="PrepareNext"/> publishes the next key straight away, and
/// <see cref="Switch"/> makes it the current one once it has been published for <c>KeyAnnouncePeriod</c>. The old key stays
/// published for <c>RetiredKeyPeriod</c>, then is deleted. A key the state file names but the key store doesn't have (a
/// rebuilt DC) is dropped; when that was the current key, the announced one takes over, or a new key is made, and apps that
/// pin keys must pin it (event 8404). A state file that can't be read is never replaced: nothing is signed until it's fixed.
/// </remarks>
public sealed partial class OidcKeyRing(IOidcKeyStore store, IOptionsMonitor<OidcClientsPolicy> policy, TimeProvider time, ILogger<OidcKeyRing> logger) : IDisposable
{
    /// <summary>How long an ID token is valid. Retired keys stay published far longer (<c>RetiredKeyPeriod</c>).</summary>
    public static readonly TimeSpan IdTokenLifetime = TimeSpan.FromMinutes(5);

    /// <summary>How long a load that failed is answered from memory before the store is tried again.</summary>
    private static readonly TimeSpan RetryAfter = TimeSpan.FromSeconds(30);

    private const int StateVersion = 1;
    private const int MaxKeys = 8;

    private static readonly JsonSerializerOptions StateJson = new(ChannelProtocol.JsonOptions) { WriteIndented = true };

    private readonly Lock _gate = new();
    private readonly Dictionary<string, Opened> _open = new(StringComparer.Ordinal);
    private List<Entry>? _entries;
    private bool _problemLogged;
    // A monotonic timestamp of the last time the store failed (reading, saving, making a key), so a broken data folder or key
    // store isn't retried (and a key made) on every request.
    private long? _failedAt;

    /// <summary>The published keys, the current one first, after dropping replaced keys whose time is up. Makes the first key when there's none.</summary>
    /// <exception cref="OidcKeyException">The keys can't be read or made.</exception>
    public IReadOnlyList<OidcPublicKey> Keys()
    {
        lock (_gate)
        {
            var settings = policy.CurrentOrNull();
            Load();
            Prune(settings);
            return [.. _entries.OrderBy(entry => entry.Status).Select(entry => Describe(entry, settings))];
        }
    }

    /// <summary>
    /// Whether <paramref name="signature"/> is an RS256 signature of <paramref name="input"/> by the published key
    /// <paramref name="kid"/> (current, announced or not yet retired).
    /// </summary>
    /// <exception cref="OidcKeyException">The keys can't be read.</exception>
    internal bool Verify(string kid, byte[] input, byte[] signature)
    {
        lock (_gate)
        {
            Load();
            // A replaced key whose time is up verifies nothing, whether or not anyone listed the keys since.
            Prune(policy.CurrentOrNull());
            return _entries.FirstOrDefault(entry => string.Equals(entry.Kid, kid, StringComparison.Ordinal)) is { } entry &&
                _open[entry.Name].Key.VerifyData(input, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
    }

    /// <summary>
    /// Signs <paramref name="payload"/> with the current key as a compact JWS. The header is always
    /// <c>{"alg":"RS256","typ":"JWT","kid":...}</c>; nothing else can be put in it.
    /// </summary>
    /// <exception cref="OidcKeyException">The keys can't be read or made.</exception>
    internal (string Token, string Kid) Sign(JsonObject payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        lock (_gate)
        {
            Load();
            ThrowIfCoolingDown();
            var current = _entries.Single(entry => entry.Status == OidcKeyStatus.Current);
            var header = new JsonObject { ["alg"] = "RS256", ["typ"] = "JWT", ["kid"] = current.Kid };
            var input = Encode(header) + "." + Encode(payload);
            var signature = _open[current.Name].Key.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            return (input + "." + Base64Url.EncodeToString(signature), current.Kid);
        }
    }


    /// <summary>Makes the next key and publishes it straight away, so apps can pin it before <see cref="Switch"/>.</summary>
    /// <exception cref="OidcKeyException">A next key is already announced, the settings can't be used, or the key can't be made.</exception>
    public OidcPublicKey PrepareNext(string admin)
    {
        lock (_gate)
        {
            var settings = Settings();
            Load();
            Prune(settings);
            ThrowIfCoolingDown();
            if (_entries.FirstOrDefault(entry => entry.Status == OidcKeyStatus.Next) is { } announced)
            {
                throw new OidcKeyException(OidcErrorCodes.KeyChangeRefused, $"The next key ({announced.Kid}) is already announced. Switch to it once it's time.");
            }

            if (_entries.Count >= MaxKeys)
            {
                throw new OidcKeyException(OidcErrorCodes.KeyChangeRefused, "Too many keys are still published. Wait until the replaced ones are retired.");
            }

            var (entry, key) = Create(OidcKeyStatus.Next);
            List<Entry> updated = [.. _entries, entry];
            try
            {
                Persist(updated);
            }
            catch (OidcKeyException)
            {
                key.Key.Dispose();
                TryDelete(entry.Name);
                throw;
            }

            _open[entry.Name] = key;
            _entries = updated;
            var described = Describe(entry, settings);
            LogAnnounced(logger, admin, entry.Kid, described.SwitchableAt!.Value);
            return described;
        }
    }

    /// <summary>
    /// Makes the announced key the current one, once it has been published for <c>KeyAnnouncePeriod</c>. The key it replaces
    /// stays published for <c>RetiredKeyPeriod</c>.
    /// </summary>
    /// <exception cref="OidcKeyException">No key is announced, it's too early, the settings can't be used, or the state can't be saved.</exception>
    public OidcPublicKey Switch(string admin)
    {
        lock (_gate)
        {
            var settings = Settings();
            Load();
            Prune(settings);
            ThrowIfCoolingDown();
            var next = _entries.FirstOrDefault(entry => entry.Status == OidcKeyStatus.Next)
                ?? throw new OidcKeyException(OidcErrorCodes.KeyChangeRefused, "No next key is announced. Prepare one first.");
            var now = time.GetUtcNow();
            var switchable = next.AnnouncedAt!.Value + settings.KeyAnnouncePeriod;
            if (now < switchable)
            {
                throw new OidcKeyException(OidcErrorCodes.KeyChangeRefused,
                    $"The next key can become the current one from {switchable:yyyy-MM-dd HH:mm} UTC, so apps that pin keys have time to add it.");
            }

            var current = _entries.Single(entry => entry.Status == OidcKeyStatus.Current);
            List<Entry> updated =
            [
                .. _entries.Select(entry =>
                    entry == current ? entry with { Status = OidcKeyStatus.Retiring, RetiringSince = now }
                    : entry == next ? entry with { Status = OidcKeyStatus.Current }
                    : entry),
            ];
            Persist(updated);
            _entries = updated;
            LogSwitched(logger, admin, next.Kid, current.Kid, now + settings.RetiredKeyPeriod);
            return Describe(updated.Single(entry => entry.Status == OidcKeyStatus.Current), settings);
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            foreach (var opened in _open.Values)
            {
                opened.Key.Dispose();
            }

            _open.Clear();
            _entries = null;
        }
    }

    /// <summary>The public half of <paramref name="key"/> as JWK members (base64url) and its RFC 7638 thumbprint.</summary>
    public static (string N, string E, string Kid) PublicJwk(RSA key)
    {
        ArgumentNullException.ThrowIfNull(key);
        var parameters = key.ExportParameters(includePrivateParameters: false);
        var n = Base64Url.EncodeToString(parameters.Modulus);
        var e = Base64Url.EncodeToString(parameters.Exponent);
        // RFC 7638 §3.2: the required members only, in lexicographic order, with no whitespace.
        var canonical = $$"""{"e":"{{e}}","kty":"RSA","n":"{{n}}"}""";
        return (n, e, Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))));
    }

    private OidcClientsPolicy Settings() =>
        policy.CurrentOrNull() ?? throw new OidcKeyException(OidcErrorCodes.NotConfigured, $"The {OidcClientsPolicy.SectionName} settings can't be used, so the key wasn't changed.");

    // Reads the state once; afterwards only this class changes it.
    [System.Diagnostics.CodeAnalysis.MemberNotNull(nameof(_entries))]
    private void Load()
    {
        if (_entries is not null)
        {
            return;
        }

        ThrowIfCoolingDown();
        LoadNow();
        _failedAt = null;
        _problemLogged = false;
    }

    private bool CoolingDown => _failedAt is { } failedAt && time.GetElapsedTime(failedAt) < RetryAfter;

    private void ThrowIfCoolingDown()
    {
        if (CoolingDown)
        {
            throw Unavailable();
        }
    }

    [System.Diagnostics.CodeAnalysis.MemberNotNull(nameof(_entries))]
    private void LoadNow()
    {
        string? text;
        try
        {
            text = store.ReadState();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw Problem($"the list of signing keys ({store.StateLocation}) can't be read ({ex.Message})");
        }

        List<Entry> entries;
        if (text is null)
        {
            entries = [];
        }
        else if (Parse(text) is { } parsed)
        {
            entries = parsed;
        }
        else
        {
            throw Problem($"the list of signing keys ({store.StateLocation}) is damaged. Fix it, or delete that file to start over with a new key (apps that pin keys must pin the new one)");
        }

        var opened = new Dictionary<string, Opened>(StringComparer.Ordinal);
        Entry? created = null;
        try
        {
            var kept = new List<Entry>();
            foreach (var entry in entries)
            {
                RSA? key;
                try
                {
                    key = store.OpenKey(entry.Name);
                }
                catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
                {
                    throw Problem($"the signing key {entry.Kid} {store.Location} can't be opened ({ex.Message})");
                }

                if (key is null)
                {
                    LogMissing(logger, entry.Kid, entry.Status.ToString(), store.Location);
                    continue;
                }

                // The key is there but isn't the one the list names: the list is damaged, never a reason to replace keys.
                var jwk = PublicJwk(key);
                opened[entry.Name] = new Opened(key, jwk.N, jwk.E);
                if (jwk.Kid != entry.Kid)
                {
                    throw Problem($"the signing key named in {store.StateLocation} as {entry.Kid} has another thumbprint ({jwk.Kid}). Fix the file, or delete it to start over with a new key (apps that pin keys must pin the new one)");
                }

                kept.Add(entry);
            }

            if (!kept.Any(entry => entry.Status == OidcKeyStatus.Current))
            {
                // The announced key is already pinned by careful apps, so it takes over before a brand new one would.
                if (kept.FirstOrDefault(entry => entry.Status == OidcKeyStatus.Next) is { } next)
                {
                    kept[kept.IndexOf(next)] = next with { Status = OidcKeyStatus.Current };
                }
                else
                {
                    (created, var key) = Create(OidcKeyStatus.Current);
                    opened[created.Name] = key;
                    kept.Add(created);
                }
            }

            if (text is null || !kept.SequenceEqual(entries))
            {
                Persist(kept);
            }

            if (created is not null)
            {
                LogCreated(logger, created.Kid, store.Location);
            }

            foreach (var (name, key) in opened)
            {
                _open[name] = key;
            }

            _entries = kept;
        }
        catch
        {
            foreach (var key in opened.Values)
            {
                key.Key.Dispose();
            }

            // A key no saved list names would never be used or retired.
            if (created is not null)
            {
                TryDelete(created.Name);
            }

            throw;
        }
    }

    // Replaced keys leave the key set (and the key store) once tokens they signed can't be valid any more. Never while the
    // settings can't be read: publishing a key too long is harmless, too short breaks sign-ins.
    private void Prune(OidcClientsPolicy? settings)
    {
        if (settings is null || _entries is null || CoolingDown)
        {
            return;
        }

        var now = time.GetUtcNow();
        var expired = _entries.Where(entry => entry.Status == OidcKeyStatus.Retiring && entry.RetiringSince + settings.RetiredKeyPeriod <= now).ToList();
        if (expired.Count == 0)
        {
            return;
        }

        List<Entry> updated = [.. _entries.Except(expired)];
        try
        {
            Persist(updated);
        }
        catch (OidcKeyException)
        {
            return;
        }

        _entries = updated;
        foreach (var entry in expired)
        {
            if (_open.Remove(entry.Name, out var key))
            {
                key.Key.Dispose();
            }

            LogRetired(logger, entry.Kid, TryDelete(entry.Name) ? "and was deleted from the key store" : "but couldn't be deleted from the key store (event 8406)");
        }
    }

    private (Entry Entry, Opened Key) Create(OidcKeyStatus status)
    {
        string name;
        try
        {
            name = store.CreateKey();
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
        {
            throw Problem($"a signing key couldn't be made {store.Location} ({ex.Message})");
        }

        RSA? key;
        try
        {
            key = store.OpenKey(name);
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
        {
            TryDelete(name);
            throw Problem($"a new signing key {store.Location} couldn't be opened ({ex.Message})");
        }

        if (key is null)
        {
            TryDelete(name);
            throw Problem($"a new signing key {store.Location} couldn't be opened");
        }

        var now = time.GetUtcNow();
        var (n, e, kid) = PublicJwk(key);
        return (new Entry(name, kid, status, now, status == OidcKeyStatus.Next ? now : null), new Opened(key, n, e));
    }

    private void Persist(List<Entry> entries)
    {
        try
        {
            store.WriteState(JsonSerializer.Serialize(new State(StateVersion, entries), StateJson));
            _problemLogged = false;
            _failedAt = null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw Problem($"the list of signing keys ({store.StateLocation}) couldn't be saved ({ex.Message})");
        }
    }

    private bool TryDelete(string name)
    {
        try
        {
            store.DeleteKey(name);
            return true;
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
        {
            LogNotDeleted(logger, name, ex.Message.TrimEnd('.'));
            return false;
        }
    }

    private OidcKeyException Problem(string problem)
    {
        _failedAt = time.GetTimestamp();
        if (!_problemLogged)
        {
            _problemLogged = true;
            LogUnusable(logger, problem);
        }

        return Unavailable();
    }

    private static OidcKeyException Unavailable() =>
        new(OidcErrorCodes.KeyUnavailable, "SHIP's signing key can't be used right now. The broker's event log says why.");

    private OidcPublicKey Describe(Entry entry, OidcClientsPolicy? settings)
    {
        var opened = _open[entry.Name];
        return new OidcPublicKey(
            entry.Kid,
            opened.N,
            opened.E,
            entry.Status,
            entry.CreatedAt,
            entry.Status == OidcKeyStatus.Next && settings is not null ? entry.AnnouncedAt + settings.KeyAnnouncePeriod : null,
            entry.Status == OidcKeyStatus.Retiring && settings is not null ? entry.RetiringSince + settings.RetiredKeyPeriod : null);
    }

    private static string Encode(JsonObject json) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(json.ToJsonString()));

    private static List<Entry>? Parse(string text)
    {
        State? state;
        try
        {
            state = JsonSerializer.Deserialize<State>(text, StateJson);
        }
        catch (JsonException)
        {
            return null;
        }

        if (state is not { Version: StateVersion, Keys: { Count: <= MaxKeys } keys } ||
            keys.Any(entry => entry is null || string.IsNullOrWhiteSpace(entry.Name) || string.IsNullOrWhiteSpace(entry.Kid) || !Enum.IsDefined(entry.Status) ||
                              (entry.Status == OidcKeyStatus.Next && entry.AnnouncedAt is null) ||
                              (entry.Status == OidcKeyStatus.Retiring && entry.RetiringSince is null)) ||
            keys.Count(entry => entry.Status == OidcKeyStatus.Current) != 1 || keys.Count(entry => entry.Status == OidcKeyStatus.Next) > 1 ||
            keys.Select(entry => entry.Name).Distinct(StringComparer.Ordinal).Count() != keys.Count)
        {
            return null;
        }

        return [.. keys];
    }

    /// <param name="Name">The key's name in the key store.</param>
    /// <param name="Kid">Its thumbprint when it was made, checked again whenever it's opened.</param>
    private sealed record Entry(
        string Name, string Kid, OidcKeyStatus Status, DateTimeOffset CreatedAt, DateTimeOffset? AnnouncedAt = null, DateTimeOffset? RetiringSince = null);

    private sealed record State(int Version, IReadOnlyList<Entry> Keys);

    private sealed record Opened(RSA Key, string N, string E);

    [LoggerMessage(EventId = 8400, Level = LogLevel.Information, Message = "SHIP made its OpenID Connect signing key {KeyId} {Location}. Its private half can't be exported. Apps that pin keys pin this one.")]
    private static partial void LogCreated(ILogger logger, string keyId, string location);

    [LoggerMessage(EventId = 8401, Level = LogLevel.Information, Message = "{Admin} announced the next OpenID Connect signing key {KeyId}. It's published now and can become the current key from {SwitchableAt:u}.")]
    private static partial void LogAnnounced(ILogger logger, string admin, string keyId, DateTimeOffset switchableAt);

    [LoggerMessage(EventId = 8402, Level = LogLevel.Information, Message = "{Admin} switched the OpenID Connect signing key to {KeyId}. The replaced key {Replaced} stays published until {Until:u}.")]
    private static partial void LogSwitched(ILogger logger, string admin, string keyId, string replaced, DateTimeOffset until);

    [LoggerMessage(EventId = 8403, Level = LogLevel.Information, Message = "The replaced OpenID Connect signing key {KeyId} was retired: it's no longer published, {Deleted}.")]
    private static partial void LogRetired(ILogger logger, string keyId, string deleted);

    [LoggerMessage(EventId = 8404, Level = LogLevel.Error, Message = "The {Status} OpenID Connect signing key {KeyId} isn't {Location} any more (a rebuilt or restored server), so it was dropped. If it was the current key, apps that pin keys must pin the new one.")]
    private static partial void LogMissing(ILogger logger, string keyId, string status, string location);

    [LoggerMessage(EventId = 8405, Level = LogLevel.Error, Message = "Nothing is signed for apps until this is fixed: {Problem}.")]
    private static partial void LogUnusable(ILogger logger, string problem);

    [LoggerMessage(EventId = 8406, Level = LogLevel.Warning, Message = "A retired OpenID Connect signing key ({Name}) couldn't be deleted from the key store: {Reason}. It's no longer published or used.")]
    private static partial void LogNotDeleted(ILogger logger, string name, string reason);
}
