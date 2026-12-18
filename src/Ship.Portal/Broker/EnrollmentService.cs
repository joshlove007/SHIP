using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Ship.Channel;

namespace Ship.Portal.Broker;

/// <summary>
/// Issues the one-time code inside an enrollment token and pins the broker that presents it. Only one enrollment is
/// open at a time; creating a new one cancels the previous code.
/// </summary>
internal sealed class EnrollmentService(BrokerTrustStore trustStore, PortalChannelIdentity identity, TimeProvider timeProvider)
{
    public static readonly TimeSpan CodeLifetime = TimeSpan.FromMinutes(30);

    private readonly Lock _gate = new();
    private PendingEnrollment? _pending;
    private bool _blocked;

    /// <exception cref="InvalidOperationException">Pairing is blocked (<see cref="Block"/>).</exception>
    public EnrollmentToken Create(Uri channelUrl)
    {
        ArgumentNullException.ThrowIfNull(channelUrl);
        if (channelUrl.Scheme != "wss")
        {
            throw new ArgumentException("The broker address must start with wss://", nameof(channelUrl));
        }

        var code = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(24));
        lock (_gate)
        {
            if (_blocked)
            {
                throw new InvalidOperationException("No broker can be paired while direct LDAP is being set up or is in use.");
            }

            _pending = new PendingEnrollment(Hash(code), timeProvider.GetUtcNow() + CodeLifetime);
        }

        return new EnrollmentToken(channelUrl, identity.Fingerprint, code);
    }

    public DateTimeOffset? PendingUntil
    {
        get
        {
            lock (_gate)
            {
                return _pending is { } pending && pending.ExpiresAt > timeProvider.GetUtcNow() ? pending.ExpiresAt : null;
            }
        }
    }

    /// <summary>
    /// Drops the open code and refuses new ones and every pairing until <see cref="Unblock"/>: setup is switching to direct
    /// LDAP, or has. Checked under the same lock as <see cref="TryEnroll"/>, so no broker can pair once this returns.
    /// </summary>
    public void Block()
    {
        lock (_gate)
        {
            _blocked = true;
            _pending = null;
        }
    }

    /// <summary>Lets pairing happen again, with a new code (the switch to direct LDAP failed, or direct LDAP was turned off).</summary>
    public void Unblock()
    {
        lock (_gate)
        {
            _blocked = false;
            _pending = null;
        }
    }

    public bool IsBlocked
    {
        get
        {
            lock (_gate)
            {
                return _blocked;
            }
        }
    }

    /// <summary>Uses up the code and trusts <paramref name="brokerFingerprint"/> if the code is the open, unexpired one.</summary>
    public bool TryEnroll(string? code, string brokerFingerprint)
    {
        if (string.IsNullOrEmpty(code))
        {
            return false;
        }

        lock (_gate)
        {
            if (_blocked || _pending is not { } pending || pending.ExpiresAt <= timeProvider.GetUtcNow() ||
                !CryptographicOperations.FixedTimeEquals(pending.CodeHash, Hash(code)))
            {
                return false;
            }

            _pending = null;
            // Inside the lock, so whoever calls Block next sees the broker as paired.
            trustStore.Trust(brokerFingerprint, timeProvider.GetUtcNow());
        }

        return true;
    }

    private static byte[] Hash(string code) => SHA256.HashData(Encoding.UTF8.GetBytes(code));

    private sealed record PendingEnrollment(byte[] CodeHash, DateTimeOffset ExpiresAt);
}
