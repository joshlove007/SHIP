using System.Security.Cryptography;
using System.Text;

namespace Ship.Portal.Broker;

/// <summary>
/// Gate for the first-run setup. Until a broker is enrolled nobody can sign in (sign-in goes through the broker), so
/// the setup page asks for a code that is only written to the container log, where only the Docker admin can see it.
/// </summary>
internal sealed partial class SetupCodeService
{
    private const int MaxFailedAttempts = 10;
    private const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    private readonly BrokerTrustStore _trustStore;
    private readonly byte[] _codeHash;
    private readonly Lock _gate = new();
    private int _failedAttempts;

    public SetupCodeService(BrokerTrustStore trustStore, ILogger<SetupCodeService> logger)
    {
        _trustStore = trustStore;
        var code = string.Join('-', Enumerable.Range(0, 3).Select(_ => RandomNumberGenerator.GetString(Alphabet, 4)));
        _codeHash = Hash(code);
        if (trustStore.Current is null)
        {
            LogSetupCode(logger, code);
        }
    }

    /// <summary>True until a broker has been enrolled.</summary>
    public bool IsSetupOpen => _trustStore.Current is null;

    public bool IsLockedOut
    {
        get
        {
            lock (_gate)
            {
                return _failedAttempts >= MaxFailedAttempts;
            }
        }
    }

    public bool Verify(string? code)
    {
        if (!IsSetupOpen || string.IsNullOrWhiteSpace(code))
        {
            return false;
        }

        lock (_gate)
        {
            if (_failedAttempts >= MaxFailedAttempts)
            {
                return false;
            }

            var normalized = code.Trim().ToUpperInvariant().Replace(" ", string.Empty, StringComparison.Ordinal);
            if (CryptographicOperations.FixedTimeEquals(_codeHash, Hash(normalized)))
            {
                return true;
            }

            _failedAttempts++;
            return false;
        }
    }

    private static byte[] Hash(string code) => SHA256.HashData(Encoding.UTF8.GetBytes(code));

    [LoggerMessage(Level = LogLevel.Warning, Message = "SHIP isn't set up yet. Open /setup and enter this setup code: {SetupCode} (it changes when the container restarts)")]
    private static partial void LogSetupCode(ILogger logger, string setupCode);
}
