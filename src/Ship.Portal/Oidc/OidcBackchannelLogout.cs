using System.Net;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;

namespace Ship.Portal.Oidc;

/// <summary>
/// Back-channel logout (OpenID Connect Back-Channel Logout 1.0): when someone ends a SHIP session (signing out, here or in a
/// docked frame, signing out elsewhere, an admin, a password change or reset, "Wasn't me"), every app that session signed in
/// to and that has a back-channel address is sent a <c>logout_token</c> for that session's <c>sid</c>, from the server. A
/// HomePort set up for "Sign in with SHIP" gets one without anyone registering anything (<c>OidcHomePort</c> on the broker).
/// </summary>
/// <remarks>
/// Never in the way of the sign-out itself: the work is queued and done here in the background, with a short timeout per try.
/// A <c>429</c>, a <c>5xx</c> or no answer is tried again a few times; any other answer (<c>200</c>, <c>400</c> for a token the
/// app refused, <c>404</c> when it has this switched off) is final. Redirects aren't followed. Sessions that only went idle
/// or expired aren't sent: the app keeps its own session as long as it likes.
/// </remarks>
internal sealed partial class OidcBackchannelLogout : BackgroundService
{
    public const string HttpClientName = "ship.oidc.backchannel";

    /// <summary>How long one try may take.</summary>
    public static readonly TimeSpan TryTimeout = TimeSpan.FromSeconds(5);

    /// <summary>The waits before the second, third and fourth try.</summary>
    public static readonly IReadOnlyList<TimeSpan> RetryDelays = [TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(30)];

    private const int MaxQueued = 1000;

    private readonly System.Threading.Channels.Channel<Job> _queue = System.Threading.Channels.Channel.CreateBounded<Job>(new System.Threading.Channels.BoundedChannelOptions(MaxQueued)
    {
        // Wait, not DropWrite: TryWrite then says false when it's full, so a job that isn't queued is logged (DropWrite drops it
        // and still says true).
        FullMode = System.Threading.Channels.BoundedChannelFullMode.Wait,
        SingleReader = true,
    });

    /// <summary>How many apps are told at once.</summary>
    internal const int MaxConcurrent = 8;

    private readonly SemaphoreSlim _sending = new(MaxConcurrent);
    private readonly OidcAccountApps _accountApps;
    private readonly SessionChains _chains;
    private readonly SessionActivity _sessions;
    private readonly BrokerClient _broker;
    private readonly IHttpClientFactory _http;
    private readonly TimeProvider _time;
    private readonly ILogger<OidcBackchannelLogout> _logger;

    public OidcBackchannelLogout(
        SessionActivity sessions, OidcAccountApps accountApps, SessionChains chains, BrokerClient broker, IHttpClientFactory http, TimeProvider time,
        ILogger<OidcBackchannelLogout> logger)
    {
        ArgumentNullException.ThrowIfNull(sessions);
        _accountApps = accountApps;
        _chains = chains;
        _sessions = sessions;
        _broker = broker;
        _http = http;
        _time = time;
        _logger = logger;
        sessions.SessionsEnded += Enqueue;
        sessions.AccountEnded += EnqueueAccount;
    }

    /// <summary>
    /// Every session of an account was ended (not keeping the one it was done from): each app the account signed in to lately
    /// ends all of the person's sessions (<c>sub</c> alone), also those whose SHIP session has already gone idle.
    /// </summary>
    internal void EnqueueAccount(string? sid, string? account, bool keptOne)
    {
        // Linked sign-ins are dropped with the account's sessions (C30 §2), each app told of each sid it was given first (also
        // those whose sessions went idle long ago, or apps the account list no longer has), then by account below.
        if (!keptOne)
        {
            Write([.. _chains.DropAccount(sid, account).SelectMany(chain =>
                chain.Members.SelectMany(member => member.Clients.Select(client => (client, member.Sid, chain.Account))))]);
        }

        if (keptOne || _accountApps.Find(sid, account) is not { } entry)
        {
            return;
        }

        foreach (var app in entry.Apps)
        {
            Write(new Job(app.ClientId, null, entry.Account, entry.Subject, AccountSid: entry.Sid, AppSequence: app.Sequence));
        }
    }

    /// <summary>One app to tell about one ended session (<see cref="Sid"/>), or about a person (<see cref="Subject"/> alone).</summary>
    /// <param name="ClientId">The app.</param>
    /// <param name="AccountSid">For an account-wide end: the account in <see cref="OidcAccountApps"/>, forgotten for this app once it answers.</param>
    /// <param name="Sids">Several ended sessions for the same app, told one after another (<see cref="Sid"/> is then null).</param>
    /// <param name="Unanswered">The app let a sid's tries all go unanswered just before: one try each, until it answers.</param>
    internal sealed record Job(
        string ClientId, string? Sid, string Account, string? Subject = null, string? AccountSid = null, long AppSequence = 0,
        IReadOnlyList<string>? Sids = null, bool Unanswered = false)
    {
        public int Tokens => Sids?.Count ?? 1;
    }

    public static void AddTo(IServiceCollection services)
    {
        services.AddHttpClient(HttpClientName, client => client.Timeout = Timeout.InfiniteTimeSpan)
            .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false })
            .RemoveAllLoggers();
        services.AddSingleton<OidcBackchannelLogout>();
        services.AddHostedService(provider => provider.GetRequiredService<OidcBackchannelLogout>());
    }

    /// <summary>Queues a logout token for each app each session signed in to. Returns at once.</summary>
    internal void Enqueue(IReadOnlyList<SessionRecord> ended, SessionActivity.KeptSession? kept = null)
    {
        if (kept is not null)
        {
            EnqueueKeeping(ended, kept);
            return;
        }

        foreach (var session in ended)
        {
            // A session that really ended takes its linked sign-ins with it (C30 §2): every sid of the chain, to each app it was given.
            var tell = new List<(string Client, string Sid, string Account)>();
            var chain = _chains.TakeChainOf(session.Id, _sessions.IsLiveRecord, out _);
            if (chain is not null)
            {
                foreach (var member in chain.Members)
                {
                    tell.AddRange(member.Clients.Select(client => (client, member.Sid, session.Account)));

                    // An earlier sign-in of the chain still open ends with it: its apps are told here, and nothing may keep it alive.
                    if (member.RecordId != session.Id)
                    {
                        _sessions.EndRecord(member.RecordId, tellApps: false);
                    }
                }
            }

            tell.AddRange((session.OidcClients ?? []).Select(client => (client, OidcSessionIds.ForSessionRecord(session.Id), session.Account)));
            Write(tell);
        }
    }

    // Every session of an account but one ended (a password change keeps the session it was made from): every other sign-in of
    // the account's chains ends too, also those no longer open, and each app is told of each sid it was given. The kept session
    // is never ended or named, wherever it was in its chain.
    private void EnqueueKeeping(IReadOnlyList<SessionRecord> ended, SessionActivity.KeptSession kept)
    {
        var tell = new List<(string Client, string Sid, string Account)>();
        foreach (var (member, account) in _chains.TrimAccount(kept.AccountSid, kept.Account, kept.RecordId))
        {
            tell.AddRange(member.Clients.Select(client => (client, member.Sid, account)));
            _sessions.EndRecord(member.RecordId, tellApps: false);
        }

        foreach (var session in ended.Where(session => session.Id != kept.RecordId))
        {
            tell.AddRange((session.OidcClients ?? []).Select(client => (client, OidcSessionIds.ForSessionRecord(session.Id), session.Account)));
        }

        Write(tell);
    }

    /// <summary>Another person signed in in the chain's browser (C30 §2): every sid of the chain, to each app it was given.</summary>
    internal void EnqueueChain(SessionChains.Chain chain) =>
        Write([.. chain.Members.SelectMany(member => member.Clients.Select(client => (client, member.Sid, chain.Account)))]);

    // One job per app and account, with all its sids: a chain of any size is a few jobs. What the queue has no room for waits
    // in memory (the chains it came from are already gone, so dropping it would lose it), never blocking the sign-out.
    private void Write(IReadOnlyList<(string Client, string Sid, string Account)> tell)
    {
        foreach (var batch in tell.Distinct().GroupBy(item => (item.Client, item.Account)))
        {
            string[] sids = [.. batch.Select(item => item.Sid)];
            Write(new Job(batch.Key.Client, sids.Length == 1 ? sids[0] : null, batch.Key.Account, Sids: sids.Length == 1 ? null : sids));
        }
    }

    // admitted: the rest of a job already taken from the queue, put back at its end; never dropped.
    private void Write(Job job, bool admitted = false)
    {
        lock (_waitingGate)
        {
            // What waits (for room in the queue, or in an app's line) is bounded by what the chains and sessions can hold, so
            // only a flood from elsewhere reaches this.
            if (!admitted && _waitingTokens + job.Tokens > MaxWaitingTokens)
            {
                LogDropped(_logger, job.ClientId, job.Account);
                return;
            }

            if (_waiting.Count == 0 && _queue.Writer.TryWrite(job))
            {
                return;
            }

            _waiting.Enqueue(job);
            _waitingTokens += job.Tokens;
            MoveWaiting();
        }
    }

    // Under _waitingGate: as much of what waits as the queue has room for, in order.
    private void MoveWaiting()
    {
        while (_waiting.TryPeek(out var next) && _queue.Writer.TryWrite(next))
        {
            _waiting.Dequeue();
            _waitingTokens -= next.Tokens;
        }
    }

    /// <summary>Jobs in the queue and waiting for room in it.</summary>
    internal int Pending
    {
        get
        {
            lock (_waitingGate)
            {
                return _queue.Reader.Count + _waiting.Count + _apps.Values.Sum(app => app.Line.Count);
            }
        }
    }

    internal bool TryTake(out Job job)
    {
        var taken = _queue.Reader.TryRead(out job!);
        lock (_waitingGate)
        {
            MoveWaiting();
        }

        return taken;
    }

    // The most tokens all chains and sessions can call for at once: every member of every chain, and every session, each given
    // to every app it can be (and then the account-wide jobs, one per app). A waiting job holds only its app's id and the
    // sids, references to strings the chains and sessions made already (tokens are signed as they're sent), so about 8 bytes
    // a token: (50,000 + 2,000) x 50 = 2.6 million, about 21 MB, at the very worst; a few KB in any real portal.
    private const int MaxWaitingTokens = (SessionChains.MaxAllMembers + SessionActivity.MaxSessions) * SessionActivity.MaxOidcClients;
    private readonly object _waitingGate = new();
    private readonly Queue<Job> _waiting = new();
    private int _waitingTokens;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var job in _queue.Reader.ReadAllAsync(stoppingToken))
        {
            lock (_waitingGate)
            {
                MoveWaiting();
                // An app already using its share: the job waits in its app's line, counted with what waits, holding no sender.
                var app = App(job.ClientId);
                if (app.Sending >= MaxPerApp)
                {
                    app.Line.Enqueue(job);
                    _waitingTokens += job.Tokens;
                    continue;
                }

                app.Sending++;
            }

            // One at a time would let one slow app hold up every other, and all at once would flood them after a mass sign-out.
            await _sending.WaitAsync(stoppingToken);
            _ = Task.Run(() => RunAsync(job, stoppingToken), CancellationToken.None);
        }
    }

    // Under _waitingGate.
    private AppSending App(string clientId)
    {
        if (!_apps.TryGetValue(clientId, out var app))
        {
            _apps[clientId] = app = new AppSending();
        }

        return app;
    }

    private sealed class AppSending
    {
        public int Sending { get; set; }

        public Queue<Job> Line { get; } = new();
    }

    // Holding one of the senders and one of the app's shares. When done, the next job in the app's line takes both over.
    private async Task RunAsync(Job job, CancellationToken stoppingToken)
    {
        for (Job? next = job; next is { } current; )
        {
            try
            {
                await SendJobAsync(current, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                // Stopping.
            }

            lock (_waitingGate)
            {
                var app = App(current.ClientId);
                if (!stoppingToken.IsCancellationRequested && app.Line.TryDequeue(out next))
                {
                    _waitingTokens -= next.Tokens;
                }
                else
                {
                    next = null;
                    if (--app.Sending == 0 && app.Line.Count == 0)
                    {
                        _apps.Remove(current.ClientId);
                    }
                }
            }
        }

        _sending.Release();
    }

    private async Task SendJobAsync(Job job, CancellationToken stoppingToken)
    {
        if (job.Sids is { } sids)
        {
            // Once the app has let one sid's tries all go unanswered, each one after gets a single try: an app that's down
            // mustn't hold a sender for a minute per sid. Back to every try once it answers. A slice at a time, the rest going
            // to the back of the queue, so one big chain can't keep a sender long.
            var answering = !job.Unanswered;
            foreach (var sid in sids.Take(SidsPerTurn))
            {
                answering = await SendAsync(job with { Sid = sid, Sids = null }, stoppingToken, answering ? 0 : 1);
            }

            if (sids.Count > SidsPerTurn)
            {
                string[] rest = [.. sids.Skip(SidsPerTurn)];
                Write(job with { Sid = rest.Length == 1 ? rest[0] : null, Sids = rest.Length == 1 ? null : rest, Unanswered = !answering }, admitted: true);
            }
        }
        else if (job.AccountSid is null && job.Unanswered)
        {
            await SendAsync(job, stoppingToken, 1);
        }
        else if (await SendAsync(job, stoppingToken) && job is { AccountSid: { } accountSid, ClientId: { } client, Subject: { } subject })
        {
            _accountApps.Forget(accountSid, subject, new OidcAccountApps.App(client, job.AppSequence));
        }
    }

    /// <summary>How many sids of a job are sent before the rest goes to the back of the queue.</summary>
    internal const int SidsPerTurn = 10;

    /// <summary>At most this many of the senders for one app at a time.</summary>
    internal const int MaxPerApp = 2;

    // Under _waitingGate: how many senders each app is using, and its line of jobs waiting for one.
    private readonly Dictionary<string, AppSending> _apps = new(StringComparer.Ordinal);

    /// <summary>
    /// Signs and sends one job, with its retries. True once the app had its final answer (told, or it refused the token, or
    /// there's nothing to send it); false when it couldn't be reached. Never throws.
    /// </summary>
    internal async Task<bool> SendAsync(Job job, CancellationToken cancellationToken, int tries = 0)
    {
        try
        {
            for (var attempt = 0; attempt < (tries > 0 ? Math.Min(tries, RetryDelays.Count + 1) : RetryDelays.Count + 1); attempt++)
            {
                if (attempt > 0)
                {
                    await Task.Delay(RetryDelays[attempt - 1], _time, cancellationToken);
                }

                // A fresh token every try: each has its own jti and a recent iat.
                var signed = await _broker.CallAsync<OidcLogoutTokenResult>(OidcOperations.SignLogoutToken, new OidcLogoutTokenRequest(job.ClientId, job.Sid, job.Subject), cancellationToken);
                if (signed.Value is not { } token)
                {
                    // Final: nothing to send. Unavailable is only direct LDAP mode, which never changes while running.
                    if (signed.ErrorCode is OidcErrorCodes.NoBackchannel or OidcErrorCodes.UnknownClient or OidcErrorCodes.NotConfigured or OidcErrorCodes.Unavailable or BrokerErrorCodes.InvalidRequest)
                    {
                        return true;
                    }

                    LogNotSigned(_logger, job.ClientId, job.Account, signed.ErrorCode ?? "no answer");
                    continue;
                }

                using var timeout = new CancellationTokenSource(TryTimeout, _time);
                using var attemptLimit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
                try
                {
                    using var request = new HttpRequestMessage(HttpMethod.Post, token.Address)
                    {
                        Content = new FormUrlEncodedContent([new("logout_token", token.LogoutToken)]),
                    };
                    using var response = await _http.CreateClient(HttpClientName).SendAsync(request, HttpCompletionOption.ResponseHeadersRead, attemptLimit.Token);
                    if (response.StatusCode is HttpStatusCode.TooManyRequests || (int)response.StatusCode >= 500)
                    {
                        LogTryFailed(_logger, job.ClientId, job.Account, response.StatusCode is HttpStatusCode.TooManyRequests ? "it's busy (429)" : "it had a server error (5xx)");
                        continue;
                    }

                    if (response.IsSuccessStatusCode)
                    {
                        LogSent(_logger, job.ClientId, job.Account);
                    }
                    else
                    {
                        LogRefused(_logger, job.ClientId, job.Account, (int)response.StatusCode);
                    }

                    return true;
                }
                catch (Exception ex) when (ex is HttpRequestException || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
                {
                    LogTryFailed(_logger, job.ClientId, job.Account, ex is OperationCanceledException ? "it didn't answer in time" : ex.Message);
                }
            }

            LogGaveUp(_logger, job.ClientId, job.Account);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Stopping.
        }
#pragma warning disable CA1031 // A sign-out elsewhere must never take the portal down.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogFailed(_logger, ex, job.ClientId, job.Account);
        }

        return false;
    }

    [LoggerMessage(EventId = 8442, Level = LogLevel.Information, Message = "Told the app {Client} that {Account} signed out of SHIP (back-channel logout).")]
    private static partial void LogSent(ILogger logger, string client, string account);

    [LoggerMessage(EventId = 8443, Level = LogLevel.Warning, Message = "The app {Client} refused the back-channel sign-out for {Account} with {Status}; it isn't sent again.")]
    private static partial void LogRefused(ILogger logger, string client, string account, int status);

    [LoggerMessage(EventId = 8444, Level = LogLevel.Information, Message = "Telling the app {Client} that {Account} signed out didn't work this time ({Reason}); it's tried again shortly.")]
    private static partial void LogTryFailed(ILogger logger, string client, string account, string reason);

    [LoggerMessage(EventId = 8445, Level = LogLevel.Warning, Message = "The app {Client} couldn't be told that {Account} signed out of SHIP after several tries, so {Account} may still be signed in there.")]
    private static partial void LogGaveUp(ILogger logger, string client, string account);

    [LoggerMessage(EventId = 8446, Level = LogLevel.Warning, Message = "The broker didn't sign a back-channel sign-out for the app {Client} and {Account} ({Error}); it's tried again shortly.")]
    private static partial void LogNotSigned(ILogger logger, string client, string account, string error);

    [LoggerMessage(EventId = 8447, Level = LogLevel.Warning, Message = "Too many sign-outs are waiting to be sent, so the app {Client} isn't told that {Account} signed out.")]
    private static partial void LogDropped(ILogger logger, string client, string account);

    [LoggerMessage(EventId = 8448, Level = LogLevel.Error, Message = "Telling the app {Client} that {Account} signed out failed.")]
    private static partial void LogFailed(ILogger logger, Exception exception, string client, string account);
}
