using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using Ship.Broker.Core;

namespace Ship.Tests.Broker;

/// <summary>Records mail instead of sending it.</summary>
internal sealed partial class FakeMailer : IBrokerMailer
{
    private readonly System.Threading.Channels.Channel<BrokerMail> _queue = System.Threading.Channels.Channel.CreateUnbounded<BrokerMail>();
    private readonly ConcurrentQueue<BrokerMail> _sent = new();

    public bool IsConfigured { get; set; } = true;

    public IReadOnlyCollection<BrokerMail> Sent => _sent;

    /// <summary>Called before each message, like a real mailer signing in (it may throw to refuse).</summary>
    public Action? SignIn { get; set; }

    /// <summary>When set, sending fails with this, the way a mail server's refusal does.</summary>
    public Exception? Failure { get; set; }

    /// <summary>When set, sending a message it returns true for fails, the way a server refusing one recipient does.</summary>
    public Func<BrokerMail, bool>? Refuses { get; set; }

    public Task SendAsync(BrokerMail mail, CancellationToken cancellationToken)
    {
        SignIn?.Invoke();
        if (Failure is { } failure)
        {
            return Task.FromException(failure);
        }

        if (Refuses?.Invoke(mail) == true)
        {
            return Task.FromException(new IOException("The mail server refused the recipient."));
        }

        _sent.Enqueue(mail);
        _queue.Writer.TryWrite(mail);
        return Task.CompletedTask;
    }

    /// <summary>The next message sent (mail goes out in the background, so it may arrive just after the broker answered).</summary>
    public async Task<BrokerMail> NextAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        return await _queue.Reader.ReadAsync(timeout.Token);
    }

    /// <summary>Gives background sends a moment to happen, for tests that check nothing was sent.</summary>
    public async Task<int> CountAfterSettlingAsync()
    {
        await Task.Delay(100);
        return _sent.Count;
    }

    /// <summary>
    /// How many messages sent match, once at least <paramref name="expected"/> did (or 10 seconds passed) and any more had a
    /// moment to follow: background sends can take a while on a busy machine.
    /// </summary>
    public async Task<int> CountAfterSettlingAsync(Func<BrokerMail, bool> match, int expected)
    {
        var waited = System.Diagnostics.Stopwatch.StartNew();
        while (_sent.Count(match) < expected && waited.Elapsed < TimeSpan.FromSeconds(10))
        {
            await Task.Delay(20);
        }

        await Task.Delay(100);
        return _sent.Count(match);
    }

    public static string CodeIn(BrokerMail mail) => Code().Match(mail.TextBody).Value;

    [GeneratedRegex(@"\b\d{8}\b")]
    private static partial Regex Code();
}
