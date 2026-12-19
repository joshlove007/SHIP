using System.Security.Cryptography;
using System.Text;

namespace Ship.Portal.Broker;

/// <summary>
/// Gate for the first-run setup. Until a broker is enrolled nobody can sign in (sign-in goes through the broker), so
/// the setup page asks for a code that is only written to the container log, where only the Docker admin can see it.
/// </summary>
/// <remarks>
/// The code has about 60 bits of randomness, so guessing is hopeless. Wrong attempts are throttled per client address
/// rather than locking setup for everyone, which would let any visitor block the real admin.
/// </remarks>
internal sealed partial class SetupCodeService
{
    public const int MaxFailuresPerWindow = 5;
    public static readonly TimeSpan FailureWindow = TimeSpan.FromMinutes(10);
    private const int MaxTrackedClients = 10_000;
    private const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    private readonly BrokerTrustStore _trustStore;
    private readonly DirectLdap.LdapModeStore? _ldap;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<SetupCodeService> _logger;
    private readonly Hosting.ProxyTrust? _proxyTrust;
    private readonly SetupOptions _options;
    private byte[] _codeHash;
    private long _generation;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, FailureCount> _failures = new(StringComparer.Ordinal);
    private bool _shownInWebsite;

    /// <param name="proxyTrust">Decides which browsers are on the home network, which need no code (none without it).</param>
    public SetupCodeService(
        BrokerTrustStore trustStore, TimeProvider timeProvider, ILogger<SetupCodeService> logger, DirectLdap.LdapModeStore? ldap = null,
        Hosting.ProxyTrust? proxyTrust = null, SetupOptions? options = null)
    {
        _trustStore = trustStore;
        _ldap = ldap;
        _proxyTrust = proxyTrust;
        _options = options ?? new SetupOptions();
        _timeProvider = timeProvider;
        _logger = logger;
        var code = NewCode();
        _codeHash = Hash(code);
        if (IsSetupOpen)
        {
            LogSetupCode(logger, code);
        }
    }

    /// <summary>
    /// After an admin unpaired the broker (or turned direct LDAP off): a fresh setup code (also written to the log), so setup can be opened again. The
    /// admin who unpaired is shown it, since they just proved to the broker they may change settings.
    /// </summary>
    public string Reopen()
    {
        var code = NewCode();
        lock (_gate)
        {
            _codeHash = Hash(code);
            // Pages unlocked with the old code (before the broker was paired) don't stay unlocked.
            _generation++;
            _failures.Clear();
            _shownInWebsite = true;
        }

        LogSetupCode(_logger, code);
        return code;
    }

    /// <summary>A fresh setup code that is only written to the log (direct LDAP was turned off).</summary>
    public void ReopenInLogOnly()
    {
        var code = NewCode();
        lock (_gate)
        {
            _codeHash = Hash(code);
            // As with Reopen: pages unlocked with an older code (before direct LDAP was turned on) don't stay unlocked.
            _generation++;
            _failures.Clear();
            _shownInWebsite = false;
        }

        LogSetupCode(_logger, code);
    }

    /// <summary>
    /// The current code was shown on the website (to an admin who unpaired the broker), not only written to the log. Such a
    /// code can pair a broker but not turn on direct LDAP: that would let a website admin choose where the service
    /// account's password is sent.
    /// </summary>
    public bool CodeShownInWebsite
    {
        get
        {
            lock (_gate)
            {
                return _shownInWebsite;
            }
        }
    }

    private static string NewCode() => string.Join('-', Enumerable.Range(0, 3).Select(_ => RandomNumberGenerator.GetString(Alphabet, 4)));

    /// <summary>True until a broker has been enrolled or direct LDAP mode configured.</summary>
    public bool IsSetupOpen => _trustStore.Current is null && _ldap?.IsConfigured != true;

    /// <summary>True while <paramref name="client"/> has used up its wrong attempts for the current window.</summary>
    public bool IsThrottled(string client)
    {
        lock (_gate)
        {
            return _failures.TryGetValue(client, out var failures) && failures.Count >= MaxFailuresPerWindow &&
                   failures.WindowStart + FailureWindow > _timeProvider.GetUtcNow();
        }
    }

    public bool Verify(string? code, string client) => Unlock(code, client) is not null;

    /// <summary>
    /// Checks the code. When it's right, returns which code it was (a generation that <see cref="Reopen"/> ends); pass that
    /// to <see cref="IsUnlocked"/> before doing anything setup allows, so a page unlocked with an old code stops working.
    /// </summary>
    public long? Unlock(string? code, string client)
    {
        if (!IsSetupOpen || string.IsNullOrWhiteSpace(code) || IsThrottled(client))
        {
            return null;
        }

        var normalized = code.Trim().ToUpperInvariant().Replace(" ", string.Empty, StringComparison.Ordinal);
        byte[] expected;
        long generation;
        lock (_gate)
        {
            expected = _codeHash;
            generation = _generation;
        }

        if (CryptographicOperations.FixedTimeEquals(expected, Hash(normalized)))
        {
            return generation;
        }

        RecordFailure(client);
        return null;
    }

    // Marks a generation handed out without the code (UnlockFromHomeNetwork), so what only the code may do can tell.
    private const long HomeNetworkFlag = 1L << 62;

    /// <summary>
    /// Unlocks setup without the code for a browser on the home network: its address is a private one SHIP can vouch for
    /// (<see cref="Hosting.ProxyTrust.PrivateClient"/>), unless <c>Ship__Setup__RequireCode</c> is <c>Always</c>. The code
    /// keeps strangers on the internet from claiming an unconfigured portal; on the LAN it adds nothing. The request must name
    /// the portal by an IP address, localhost or one of its configured host names (<see cref="SetupOptions.IsTrustedHost"/>), so
    /// a stranger's name rebound to the portal's LAN address can't use a LAN browser to skip the code. Like
    /// <see cref="Unlock"/>, returns the code's generation (null when the code is needed); it can pair a broker (by hand or
    /// with Install it for me) but not turn on direct LDAP (<see cref="IsHomeNetworkUnlock"/>).
    /// </summary>
    public long? UnlockFromHomeNetwork(HttpContext? context)
    {
        if (!IsSetupOpen || _options.RequireCode != SetupCodeRequirement.Auto || !_options.IsTrustedHost(context?.Request.Host.Host) ||
            _proxyTrust?.PrivateClient(context) is not { } client)
        {
            return null;
        }

        long generation;
        lock (_gate)
        {
            generation = _generation;
        }

        var address = client.ToString();
        LogHomeNetwork(_logger, address);
        return generation | HomeNetworkFlag;
    }

    /// <summary>Whether <paramref name="generation"/> came from <see cref="UnlockFromHomeNetwork"/> rather than the code.</summary>
    public static bool IsHomeNetworkUnlock(long? generation) => generation is { } value && (value & HomeNetworkFlag) != 0;

    /// <summary>Whether setup is open and <paramref name="generation"/> (from <see cref="Unlock"/>) is still the current code's.</summary>
    public bool IsUnlocked(long? generation)
    {
        lock (_gate)
        {
            return generation is { } value && (value & ~HomeNetworkFlag) == _generation && IsSetupOpen;
        }
    }

    /// <summary>Why something setup allows can't be done with a page unlocked by <paramref name="generation"/>, or null when it can.</summary>
    public string? LockedReason(long? generation) =>
        !IsSetupOpen ? "Setup is closed."
        : !IsUnlocked(generation) ? "The setup code has changed since this page was unlocked. Reload the page and enter the new code from the container log."
        : null;

    /// <summary>The current code's generation, as <see cref="Unlock"/> returns it for the right code. For tests.</summary>
    internal long CurrentGeneration
    {
        get
        {
            lock (_gate)
            {
                return _generation;
            }
        }
    }

    private void RecordFailure(string client)
    {
        var now = _timeProvider.GetUtcNow();
        lock (_gate)
        {
            if (_failures.Count >= MaxTrackedClients)
            {
                foreach (var stale in _failures.Where(entry => entry.Value.WindowStart + FailureWindow <= now).Select(entry => entry.Key).ToList())
                {
                    _failures.Remove(stale);
                }

                // Still full: many addresses are failing at once. Forget the oldest rather than grow without bound.
                if (_failures.Count >= MaxTrackedClients)
                {
                    _failures.Remove(_failures.MinBy(entry => entry.Value.WindowStart).Key);
                }
            }

            _failures[client] = _failures.TryGetValue(client, out var failures) && failures.WindowStart + FailureWindow > now
                ? failures with { Count = failures.Count + 1 }
                : new FailureCount(1, now);
        }
    }

    private static byte[] Hash(string code) => SHA256.HashData(Encoding.UTF8.GetBytes(code));

    private sealed record FailureCount(int Count, DateTimeOffset WindowStart);

    [LoggerMessage(EventId = 3410, Level = LogLevel.Information, Message = "Setup opened without the setup code for {Client}, a home network address SHIP can vouch for (Ship__Setup__RequireCode=Auto).")]
    private static partial void LogHomeNetwork(ILogger logger, string client);

    [LoggerMessage(Level = LogLevel.Warning, Message = "SHIP isn't set up yet. Open /setup and enter this setup code: {SetupCode} (it changes when the container restarts)")]
    private static partial void LogSetupCode(ILogger logger, string setupCode);
}
