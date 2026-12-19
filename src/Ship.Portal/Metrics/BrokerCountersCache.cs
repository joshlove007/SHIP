using System.Text.Json;
using Ship.Channel;
using Ship.Portal.Broker;

namespace Ship.Portal.Metrics;

/// <summary>
/// The broker's own counts (<see cref="ObservabilityOperations.Counters"/>) for <c>/metrics</c>: asked for at most once every
/// <see cref="FreshFor"/>, one request at a time, so scrapes can't make the broker do more work.
/// </summary>
internal sealed class BrokerCountersCache(BrokerHub hub, TimeProvider time) : IDisposable
{
    public static readonly TimeSpan FreshFor = TimeSpan.FromSeconds(15);
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(3);

    private readonly SemaphoreSlim _gate = new(1, 1);
    private BrokerCounters? _value;
    private DateTimeOffset _at = DateTimeOffset.MinValue;

    /// <summary>The counts, or null when the broker isn't there, didn't answer or doesn't know the operation (an older broker).</summary>
    public async Task<BrokerCounters?> GetAsync(CancellationToken cancellationToken)
    {
        if (time.GetUtcNow() - _at < FreshFor)
        {
            return _value;
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (time.GetUtcNow() - _at < FreshFor)
            {
                return _value;
            }

            // The attempt starts the wait, whatever comes of it: a scrape cancelled while the broker works on it can't make the
            // next one ask again at once. Until a new answer arrives, the last one stays.
            _at = time.GetUtcNow();
            BrokerCounters? value = null;
            try
            {
                var response = await hub.SendAsync(ObservabilityOperations.Counters, null, cancellationToken, Timeout);
                value = response.Success ? response.PayloadAs<BrokerCounters>() : null;
            }
            catch (Exception ex) when (ex is BrokerUnavailableException or JsonException)
            {
                value = null;
            }

            _value = value;
            return value;
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose() => _gate.Dispose();
}
