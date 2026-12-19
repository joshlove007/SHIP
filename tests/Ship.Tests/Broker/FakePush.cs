using System.Collections.Concurrent;
using System.Net;
using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core;
using Ship.Broker.Core.PushChannels;

namespace Ship.Tests.Broker;

/// <summary>One request the broker sent to a push service, as the service would have seen it.</summary>
internal sealed record PushCall(HttpMethod Method, Uri Uri, IReadOnlyDictionary<string, string> Headers, string? ContentType, string Body);

/// <summary>
/// Push services in memory: answers the broker's push requests instead of the network and records them, keeps destinations
/// in memory (standing in for the broker's encrypted files) and tokens in memory (standing in for their DPAPI files).
/// </summary>
internal sealed partial class FakePush : HttpMessageHandler, IPushDestinationStore
{
    private readonly System.Threading.Channels.Channel<PushCall> _queue = System.Threading.Channels.Channel.CreateUnbounded<PushCall>();
    private readonly ConcurrentQueue<PushCall> _calls = new();

    public IReadOnlyCollection<PushCall> Calls => _calls;

    /// <summary>What the service answers.</summary>
    public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;

    /// <summary>The stored (sealed) destination per SID.</summary>
    public ConcurrentDictionary<string, string> Destinations { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Sees each request too (the dev harness writes them to its mail file).</summary>
    public Action<PushCall>? OnCall { get; set; }

    /// <summary>When set, reading destinations fails like a broken disk would.</summary>
    public bool FailReads { get; set; }

    public Dictionary<PushChannelKind, FakeMailPasswordStore> Tokens { get; } = new()
    {
        [PushChannelKind.Ntfy] = new(),
        [PushChannelKind.Pushover] = new(),
        [PushChannelKind.Telegram] = new(),
    };

    public PushDestinationStorage Storage => PushDestinationStorage.BrokerFiles;

    /// <summary>Plugs the fake service, destination store and token stores into a test broker.</summary>
    public void Register(IServiceCollection services)
    {
        services.AddSingleton(new PushHttp(this));
        services.AddSingleton<IPushDestinationStore>(this);
        services.AddPushSecretStores(name => Tokens[Enum.GetValues<PushChannelKind>().Single(kind => name == $"push-{kind.ToString().ToLowerInvariant()}-token.bin")]);
    }

    /// <summary>The next request (codes go out in the background, so it may arrive just after the broker answered).</summary>
    public async Task<PushCall> NextAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        return await _queue.Reader.ReadAsync(timeout.Token);
    }

    /// <summary>
    /// How many requests were sent, once at least <paramref name="expected"/> were (or 10 seconds passed) and any more had a
    /// moment to follow: pushes go out in the background. Tests that check nothing was sent pass 0.
    /// </summary>
    public Task<int> CountAfterSettlingAsync(int expected = 0) => Settling.CountAsync(() => _calls.Count, expected);

    public static string CodeIn(PushCall call) => Code().Match(call.Body).Value;

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var headers = request.Headers.ToDictionary(header => header.Key, header => string.Join(",", header.Value), StringComparer.OrdinalIgnoreCase);
        var body = request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
        var call = new PushCall(request.Method, request.RequestUri!, headers, request.Content?.Headers.ContentType?.MediaType, body);
        _calls.Enqueue(call);
        OnCall?.Invoke(call);
        _queue.Writer.TryWrite(call);
        return new HttpResponseMessage(Status);
    }

    public Task<string?> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        FailReads ? Task.FromException<string?>(new IOException("The disk can't be read.")) : Task.FromResult(Destinations.TryGetValue(account.Sid, out var value) ? value : null);

    public Task<bool> WriteAsync(DirectoryAccount account, string? value, CancellationToken cancellationToken)
    {
        if (value is null)
        {
            Destinations.TryRemove(account.Sid, out _);
        }
        else
        {
            Destinations[account.Sid] = value;
        }

        return Task.FromResult(true);
    }

    [GeneratedRegex(@"\b\d{8}\b")]
    private static partial Regex Code();
}
