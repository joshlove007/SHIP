using Microsoft.Extensions.Logging;
using Ship.Channel;

namespace Ship.Broker.Core.Updates;

/// <summary>
/// The updater: runs outside the broker service (a scheduled task on Windows, a root systemd unit on Linux), checks the staged
/// release again, stops the service, swaps the old version for the new one, starts it and waits for it to connect, and puts the
/// old one back if it doesn't. Every step is recorded before it's taken, so after a crash or a reboot it carries on from there.
/// </summary>
public sealed partial class UpdateApplier(
    IUpdateSwapHost host, ReleaseFetcher fetcher, IUpdateStateStore store, ConnectedFile connected, TimeProvider timeProvider, ILogger<UpdateApplier> logger)
{
    public static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan ConnectTimeout = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan PortalDownGrace = TimeSpan.FromMinutes(30);
    public static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(5);

    /// <summary>Runs the update recorded in the state file to its end. Returns the final state (null when there was none).</summary>
    public async Task<UpdateState?> RunAsync(CancellationToken cancellationToken)
    {
        var state = store.Read();
        while (state is { IsFinished: false })
        {
            state = state.Step switch
            {
                UpdateStep.Downloading or UpdateStep.Verifying => Finish(state, BrokerUpdateResult.NotChanged, "the update was never handed to the updater"),
                UpdateStep.Staged => await CheckStagedAsync(state, cancellationToken),
                UpdateStep.Swapping => await SwapAsync(state, cancellationToken),
                UpdateStep.Swapped => await WaitForConnectionAsync(state, cancellationToken),
                UpdateStep.RollingBack => await RollBackAsync(state, cancellationToken),
                _ => Finish(state, BrokerUpdateResult.Failed, "the update was in an unknown state"),
            };
        }

        host.Unregister();
        return state;
    }

    private async Task<UpdateState> CheckStagedAsync(UpdateState state, CancellationToken cancellationToken)
    {
        foreach (var path in new[] { host.Current, host.Staged, host.Previous, host.Failed })
        {
            if (host.UntrustedReason(path) is { } reason)
            {
                return Discard(state, $"{reason}, so nothing was installed");
            }
        }

        if (!host.Exists(host.Current) || !host.Exists(host.Staged))
        {
            return Discard(state, "the installed or the staged broker is missing, so nothing was installed");
        }

        // The service checked these files, but the updater doesn't take its word for it: check them again as they are now.
        var (staged, check) = await fetcher.CheckStagedAsync(state.To, state.From, host.FileName, host.StagedFolder, cancellationToken);
        if (staged is null)
        {
            return Discard(state, check.Reason);
        }

        LogSwapping(logger, state.From, state.To);
        return Save(state with { Step = UpdateStep.Swapping });
    }

    private async Task<UpdateState> SwapAsync(UpdateState state, CancellationToken cancellationToken)
    {
        try
        {
            await host.StopServiceAsync(StopTimeout, cancellationToken);

            // Each rename is decided by what exists, so running this again after a crash finishes the same swap.
            if (host.Exists(host.Current) && host.Exists(host.Staged))
            {
                if (host.Exists(host.Previous))
                {
                    host.Delete(host.Previous);
                }

                host.Rename(host.Current, host.Previous);
            }

            if (!host.Exists(host.Current) && host.Exists(host.Staged))
            {
                host.Rename(host.Staged, host.Current);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or TimeoutException)
        {
            return Save(state with { Step = UpdateStep.RollingBack, Reason = $"the new files couldn't be put in place ({ex.Message})" });
        }

        if (!host.Exists(host.Current))
        {
            return Save(state with { Step = UpdateStep.RollingBack, Reason = "the new files couldn't be put in place" });
        }

        state = Save(state with { Step = UpdateStep.Swapped, SwappedAt = timeProvider.GetUtcNow() });
        await TryStartAsync(cancellationToken);
        return state;
    }

    private async Task<UpdateState> WaitForConnectionAsync(UpdateState state, CancellationToken cancellationToken)
    {
        // After a reboot the service may not have been started yet.
        await TryStartAsync(cancellationToken);
        var since = state.SwappedAt ?? timeProvider.GetUtcNow();
        // Five minutes from now, not from the swap: after a reboot mid-wait (a DC can take longer than that to come back) the
        // new broker gets its own chance to connect. A connection only counts if it came after the swap.
        var deadline = timeProvider.GetUtcNow() + ConnectTimeout;
        var latest = deadline + PortalDownGrace;
        while (true)
        {
            if (connected.Read() is { } seen && seen.At >= since &&
                string.Equals(ReleaseVersion.FromInformational(seen.Version), state.To, StringComparison.Ordinal))
            {
                LogSucceeded(logger, state.To, state.RequestedBy ?? "an admin");
                return Finish(state, BrokerUpdateResult.Updated, null);
            }

            var now = timeProvider.GetUtcNow();
            if (now >= deadline)
            {
                // A broker that wasn't connected before can't be judged by connecting now.
                if (!state.WasConnected)
                {
                    LogSucceeded(logger, state.To, state.RequestedBy ?? "an admin");
                    return Finish(state, BrokerUpdateResult.Updated, "installed; the broker wasn't connected before, so its connection wasn't checked");
                }

                // Nor can one whose portal is down: wait for the portal a while longer before blaming the new broker.
                if (now < latest && !await host.PortalAnswersAsync(cancellationToken))
                {
                    await host.DelayAsync(PollInterval * 6, cancellationToken);
                    continue;
                }

                return Save(state with { Step = UpdateStep.RollingBack, Reason = $"the new broker didn't connect to the portal within {ConnectTimeout.TotalMinutes:0} minutes" });
            }

            await host.DelayAsync(PollInterval, cancellationToken);
        }
    }

    private async Task<UpdateState> RollBackAsync(UpdateState state, CancellationToken cancellationToken)
    {
        var reason = state.Reason ?? "the new broker didn't work";
        try
        {
            await host.StopServiceAsync(StopTimeout, cancellationToken);
        }
        catch (Exception ex) when (ex is InvalidOperationException or TimeoutException)
        {
            // A broker that can't be stopped is most likely not running at all; the renames below find out.
            LogStartFailed(logger, ex.Message);
        }

        try
        {
            if (host.Exists(host.Previous))
            {
                if (host.Exists(host.Current))
                {
                    if (host.Exists(host.Failed))
                    {
                        host.Delete(host.Failed);
                    }

                    host.Rename(host.Current, host.Failed);
                }

                host.Rename(host.Previous, host.Current);
            }
            else if (!host.Exists(host.Current))
            {
                return Broken(state, reason, "neither the new nor the previous broker is in place");
            }

            // Otherwise nothing was moved yet (the first rename failed), so the old broker is still where it was.
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            await TryStartAsync(cancellationToken);
            return Broken(state, reason, $"putting the previous broker back failed ({ex.Message})");
        }

        await TryStartAsync(cancellationToken);
        LogRolledBack(logger, state.To, state.From, reason);
        TryDelete(host.Staged);
        return Finish(state, BrokerUpdateResult.RolledBack, reason);
    }

    private async Task TryStartAsync(CancellationToken cancellationToken)
    {
        try
        {
            await host.StartServiceAsync(cancellationToken);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or TimeoutException)
        {
            // A broker that won't start just never connects, which the wait notices.
            LogStartFailed(logger, ex.Message);
        }
    }

    private UpdateState Discard(UpdateState state, string reason)
    {
        LogRefusedByUpdater(logger, state.To, reason);
        TryDelete(host.Staged);
        return Finish(state, BrokerUpdateResult.NotChanged, reason);
    }

    private UpdateState Broken(UpdateState state, string reason, string problem)
    {
        var onDisk = string.Join(", ", new[] { host.Current, host.Previous, host.Failed, host.Staged }.Where(host.Exists));
        LogBroken(logger, state.To, reason, problem, onDisk.Length == 0 ? "nothing" : onDisk);
        return Finish(state, BrokerUpdateResult.Failed, $"{reason}, and {problem}. Install the broker again with the command from the portal");
    }

    private UpdateState Finish(UpdateState state, BrokerUpdateResult result, string? reason) =>
        Save(state.Finish(result, reason, timeProvider.GetUtcNow()));

    private UpdateState Save(UpdateState state)
    {
        store.Write(state);
        return state;
    }

    private void TryDelete(string path)
    {
        try
        {
            if (host.Exists(path))
            {
                host.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogStartFailed(logger, ex.Message);
        }
    }

    [LoggerMessage(EventId = 3112, Level = LogLevel.Warning, Message = "The updater refused to install SHIP broker {Version}, nothing was changed: {Reason}")]
    private static partial void LogRefusedByUpdater(ILogger logger, string version, string reason);

    [LoggerMessage(EventId = 3113, Level = LogLevel.Information, Message = "The updater is replacing SHIP broker {From} with {To}; the service stops for a moment.")]
    private static partial void LogSwapping(ILogger logger, string from, string to);

    [LoggerMessage(EventId = 3114, Level = LogLevel.Information, Message = "The broker was updated to {Version} (asked for by {Account}).")]
    private static partial void LogSucceeded(ILogger logger, string version, string account);

    [LoggerMessage(EventId = 3115, Level = LogLevel.Error, Message = "The update to {To} didn't work, so {From} was put back: {Reason}.")]
    private static partial void LogRolledBack(ILogger logger, string to, string from, string reason);

    [LoggerMessage(EventId = 3116, Level = LogLevel.Error, Message = "The update to {Version} failed ({Reason}) and so did putting the old broker back: {Problem}. On disk: {OnDisk}. Install the broker again with the command from the portal.")]
    private static partial void LogBroken(ILogger logger, string version, string reason, string problem, string onDisk);

    [LoggerMessage(EventId = 3118, Level = LogLevel.Warning, Message = "The updater couldn't start the broker service or tidy up: {Reason}")]
    private static partial void LogStartFailed(ILogger logger, string reason);
}
