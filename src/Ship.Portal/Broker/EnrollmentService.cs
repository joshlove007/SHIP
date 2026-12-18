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

    /// <summary>Drops the open code, for example because setup chose direct LDAP instead.</summary>
    public void Cancel()
    {
        lock (_gate)
        {
            _pending = null;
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
            if (_pending is not { } pending || pending.ExpiresAt <= timeProvider.GetUtcNow() ||
                !CryptographicOperations.FixedTimeEquals(pending.CodeHash, Hash(code)))
            {
                return false;
            }

            _pending = null;
        }

        trustStore.Trust(brokerFingerprint, timeProvider.GetUtcNow());
        return true;
    }

    private static byte[] Hash(string code) => SHA256.HashData(Encoding.UTF8.GetBytes(code));

    private sealed record PendingEnrollment(byte[] CodeHash, DateTimeOffset ExpiresAt);
}
