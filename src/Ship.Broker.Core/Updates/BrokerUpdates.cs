using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Channel;

namespace Ship.Broker.Core.Updates;

/// <summary>
/// The broker service's side of an update: who may start one, one at a time and at most three an hour, then downloading and
/// checking the release in the background and handing it to the updater. Also what the portal reads back.
/// </summary>
public sealed partial class BrokerUpdates(
    IUpdateInstaller installer,
    ReleaseFetcher fetcher,
    IUpdateStateStore store,
    IOptionsMonitor<BrokerUpdatePolicy> policy,
    TimeProvider timeProvider,
    ILogger<BrokerUpdates> logger) : IDisposable
{
    public const int MaxPerHour = 3;

    private readonly Lock _gate = new();
    private readonly Queue<DateTimeOffset> _recent = new();
    private readonly CancellationTokenSource _stopping = new();
    private Task? _running;
    private string? _available;

    /// <summary>The newest signed release the daily check found, if newer than this broker.</summary>
    public string? Available
    {
        get => Volatile.Read(ref _available);
        internal set => Volatile.Write(ref _available, value);
    }

    /// <summary>The update now running in the background, for tests to wait on.</summary>
    internal Task? Running => _running;

    /// <summary>Why the broker can't update itself right now (no key, no updater, turned off); null when it can.</summary>
    public string? Unavailable()
    {
        if (!fetcher.CanVerify)
        {
            return "this broker has no release signing key pinned yet, so it can't check a release";
        }

        if (!policy.CurrentValue.AllowFromPortal)
        {
            return "updating from the portal is turned off in the broker's Broker updates settings";
        }

        return installer.Unavailable();
    }

    /// <summary>What to put in the broker's hello.</summary>
    public bool CanSelfUpdate => Unavailable() is null;

    /// <summary>At service start: an update the service was downloading when it stopped is dropped; leftovers are removed.</summary>
    public void AtStart()
    {
        if (store.Read() is { Step: UpdateStep.Downloading or UpdateStep.Verifying } interrupted)
        {
            store.Write(interrupted.Finish(BrokerUpdateResult.NotChanged, "the broker restarted before the download was checked", timeProvider.GetUtcNow()));
            installer.DiscardStaging();
        }

        if (store.Read() is null or { IsFinished: true })
        {
            try
            {
                installer.CleanUp();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                LogCleanUpFailed(logger, ex.Message);
            }
        }
    }

    public BrokerUpdateStatus Status()
    {
        var state = store.Read();
        var unavailable = Unavailable();
        return new BrokerUpdateStatus(
            unavailable is null, unavailable, ReleaseVersion.FromInformational(installer.RunningVersion) ?? installer.RunningVersion,
            state?.PortalStep ?? BrokerUpdateStep.None, state?.Result ?? BrokerUpdateResult.None,
            state?.From, state?.To, state?.Reason, state?.RequestedBy, state?.StartedAt, state?.FinishedAt, Available);
    }

    /// <summary>
    /// Starts updating to <paramref name="version"/> for <paramref name="account"/>, who has already been checked. Returns the
    /// refusal (error code and message) when it doesn't start.
    /// </summary>
    public (string Code, string Message)? Start(string version, string account, string? address)
    {
        LogRequested(logger, account, address ?? "an unknown address", installer.RunningVersion, version);
        if (!ReleaseVersion.IsValid(version))
        {
            return Refuse(account, BrokerUpdateErrorCodes.InvalidVersion, "That isn't a SHIP release version.");
        }

        if (Unavailable() is { } unavailable)
        {
            return Refuse(account, policy.CurrentValue.AllowFromPortal ? BrokerUpdateErrorCodes.Unavailable : BrokerUpdateErrorCodes.Off, Sentence(unavailable));
        }

        var running = installer.RunningVersion;
        if (ReleaseVerifier.CheckNewer(version, running) is { } older)
        {
            return Refuse(account, BrokerUpdateErrorCodes.NotNewer, Sentence(older.Reason));
        }

        var now = timeProvider.GetUtcNow();
        string staging;
        UpdateState state;
        lock (_gate)
        {
            if ((_running is { IsCompleted: false }) || store.Read() is { IsFinished: false })
            {
                return Refuse(account, BrokerUpdateErrorCodes.InProgress, "An update is already running.");
            }

            while (_recent.TryPeek(out var at) && now - at >= TimeSpan.FromHours(1))
            {
                _recent.Dequeue();
            }

            if (_recent.Count >= MaxPerHour)
            {
                return Refuse(account, BrokerUpdateErrorCodes.RateLimited, "The broker was asked to update three times in the last hour. Try again later.");
            }

            _recent.Enqueue(now);
            try
            {
                staging = installer.PrepareStaging();
            }
            catch (UpdateRefusedException ex)
            {
                return Refuse(account, BrokerUpdateErrorCodes.Unavailable, Sentence(ex.Message));
            }

            state = new UpdateState
            {
                From = ReleaseVersion.FromInformational(running) ?? running,
                To = version,
                Step = UpdateStep.Downloading,
                StartedAt = now,
                RequestedBy = account,
                WasConnected = true,
            };
            store.Write(state);
            _running = Task.Run(() => RunAsync(state, staging, _stopping.Token));
        }

        return null;
    }

    private async Task RunAsync(UpdateState state, string staging, CancellationToken stopping)
    {
        // The fetch has its own ten-minute limit; this one also covers handing over.
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        limit.CancelAfter(ReleaseDownloader.TotalTimeLimit + TimeSpan.FromMinutes(1));
        try
        {
            var (staged, check) = await fetcher.FetchAsync(state.To, installer.RunningVersion, installer.FileName, staging, limit.Token);
            if (staged is null)
            {
                Fail(state, check.Reason);
                return;
            }

            LogVerified(logger, staged.Version, staged.Sha256, staged.Verified.KeyId);
            state = state with { Step = UpdateStep.Staged, KeyId = staged.Verified.KeyId, Sha256 = staged.Sha256 };
            store.Write(state);
            await installer.HandOffAsync(staged, limit.Token);
        }
        catch (ReleaseDownloadException ex)
        {
            Fail(state, ex.Message);
        }
        catch (UpdateRefusedException ex)
        {
            Fail(state, ex.Message);
        }
        catch (OperationCanceledException) when (!stopping.IsCancellationRequested)
        {
            Fail(state, "the update took longer than 10 minutes to prepare");
        }
        catch (OperationCanceledException)
        {
            // The service is stopping; AtStart drops the update next time.
        }
#pragma warning disable CA1031 // Whatever went wrong, the old broker keeps running and the admin is told.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            Fail(state, "the broker couldn't prepare the update (details are in its event log)", ex);
        }
    }

    private void Fail(UpdateState state, string reason, Exception? exception = null)
    {
        LogRefused(logger, exception, state.RequestedBy ?? "an admin", reason);
        try
        {
            installer.DiscardStaging();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogCleanUpFailed(logger, ex.Message);
        }

        store.Write(state.Finish(BrokerUpdateResult.NotChanged, reason, timeProvider.GetUtcNow()));
    }

    private (string Code, string Message) Refuse(string account, string code, string message)
    {
        LogRefused(logger, null, account, message);
        return (code, message);
    }

    /// <summary>"this broker has no key" becomes "This broker has no key."</summary>
    internal static string Sentence(string reason) =>
        reason.Length == 0 ? reason : char.ToUpperInvariant(reason[0]) + reason[1..] + (reason.EndsWith('.') ? "" : ".");

    public void Dispose()
    {
        _stopping.Cancel();
        _stopping.Dispose();
    }

    [LoggerMessage(EventId = 3110, Level = LogLevel.Information, Message = "{Account} asked from {Address} for the broker to update itself from {From} to {To}.")]
    private static partial void LogRequested(ILogger logger, string account, string address, string from, string to);

    [LoggerMessage(EventId = 3111, Level = LogLevel.Information, Message = "Downloaded and verified SHIP broker {Version}: SHA-256 {Sha256}, signed by release key {KeyId}. Handing it to the updater.")]
    private static partial void LogVerified(ILogger logger, string version, string sha256, string keyId);

    [LoggerMessage(EventId = 3112, Level = LogLevel.Warning, Message = "Refused to update the broker for {Account}, nothing was changed: {Reason}")]
    private static partial void LogRefused(ILogger logger, Exception? exception, string account, string reason);

    [LoggerMessage(EventId = 3118, Level = LogLevel.Warning, Message = "Couldn't remove what an earlier update left behind: {Reason}")]
    private static partial void LogCleanUpFailed(ILogger logger, string reason);
}
