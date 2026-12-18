using System.Text.Json;
using Ship.Channel;

namespace Ship.Portal.Broker;

/// <summary>The broker this portal accepts, pinned by certificate fingerprint. Not secret: it's a public-key hash.</summary>
internal sealed record TrustedBroker(string Fingerprint, DateTimeOffset EnrolledAt);

/// <summary>Remembers which broker certificate is trusted, in <c>broker.json</c> in the data directory.</summary>
internal sealed class BrokerTrustStore
{
    private readonly string _path;
    private readonly Lock _gate = new();
    private TrustedBroker? _current;

    public BrokerTrustStore(string dataPath)
    {
        _path = Path.Combine(dataPath, "broker.json");
        if (File.Exists(_path))
        {
            var stored = JsonSerializer.Deserialize<TrustedBroker>(File.ReadAllBytes(_path), ChannelProtocol.JsonOptions);
            if (stored is not null && CertificateFingerprint.Normalize(stored.Fingerprint) is { } fingerprint)
            {
                _current = stored with { Fingerprint = fingerprint };
            }
        }
    }

    public TrustedBroker? Current
    {
        get
        {
            lock (_gate)
            {
                return _current;
            }
        }
    }

    public bool IsTrusted(string fingerprint)
    {
        var current = Current;
        return current is not null && string.Equals(current.Fingerprint, fingerprint, StringComparison.Ordinal);
    }

    /// <summary>Stops trusting the paired broker (an admin unpaired it), which opens setup again.</summary>
    public void Forget()
    {
        lock (_gate)
        {
            File.Delete(_path);
            _current = null;
        }
    }

    /// <summary>Pins a new broker, replacing any previous one.</summary>
    public void Trust(string fingerprint, DateTimeOffset enrolledAt)
    {
        var normalized = CertificateFingerprint.Normalize(fingerprint) ?? throw new ArgumentException("Not a certificate fingerprint.", nameof(fingerprint));
        var broker = new TrustedBroker(normalized, enrolledAt);
        lock (_gate)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var temp = _path + ".tmp";
            File.WriteAllBytes(temp, JsonSerializer.SerializeToUtf8Bytes(broker, ChannelProtocol.JsonOptions));
            File.Move(temp, _path, overwrite: true);
            _current = broker;
        }
    }
}
