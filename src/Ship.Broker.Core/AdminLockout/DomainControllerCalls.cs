namespace Ship.Broker.Core.AdminLockout;

/// <summary>
/// Asks several domain controllers the same thing at once: a few at a time, each within its own time, and all of them within
/// an overall time, so a DC that's down or slow costs at most its timeout and the others are still answered. A DC that fails,
/// doesn't answer in time or isn't asked before the overall time is up gets a problem instead of a result.
/// </summary>
public static class DomainControllerCalls
{
    public sealed record Answer<T>(DomainController DomainController, T? Result, string? Problem, Exception? Error = null);

    public static async Task<IReadOnlyList<Answer<T>>> RunAsync<T>(
        IReadOnlyList<DomainController> domainControllers,
        Func<DomainController, TimeSpan, CancellationToken, Task<T>> call,
        int parallelism,
        TimeSpan eachTimeout,
        TimeSpan overallTimeout,
        TimeProvider time,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(domainControllers);
        ArgumentNullException.ThrowIfNull(call);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentOutOfRangeException.ThrowIfLessThan(parallelism, 1);
        var started = time.GetTimestamp();
        using var gate = new SemaphoreSlim(parallelism, parallelism);
        var answers = domainControllers.Select(async domainController =>
        {
            await gate.WaitAsync(cancellationToken);
            try
            {
                var left = overallTimeout - time.GetElapsedTime(started);
                if (left <= TimeSpan.Zero)
                {
                    return new Answer<T>(domainController, default, "SHIP ran out of time before asking it.");
                }

                var timeout = left < eachTimeout ? left : eachTimeout;
                using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                var pending = call(domainController, timeout, stop.Token);
                try
                {
                    return new Answer<T>(domainController, await pending.WaitAsync(timeout, time, cancellationToken), null);
                }
                catch (TimeoutException)
                {
                    await stop.CancelAsync();
                    // The call may still finish later; nothing waits for it, and what it says is dropped.
                    _ = pending.ContinueWith(static task => task.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
                    return new Answer<T>(domainController, default, "It didn't answer in time.");
                }
            }
#pragma warning disable CA1031 // One DC failing is reported for that DC; the others are still answered.
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
#pragma warning restore CA1031
            {
                return new Answer<T>(domainController, default, "It couldn't be reached.", ex);
            }
            finally
            {
                gate.Release();
            }
        }).ToList();
        return await Task.WhenAll(answers);
    }
}
