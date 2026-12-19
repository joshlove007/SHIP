using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminLockout;

namespace Ship.Broker.Core.Hygiene;

/// <summary>
/// The exact last sign-in of stale candidates, where that's cheap: lastLogon isn't replicated, so it's the newest of every
/// domain controller's. With one DC (the broker's own) the search already read it; with more, each other DC is asked for
/// each candidate (with the broker's rights, for lastLogon only, which isn't confidential, like a user's Overview does),
/// unless that's more than <c>budget</c> reads. A candidate any DC didn't answer for stays approximate (lastLogonTimestamp),
/// but the newest lastLogon of the DCs that did answer is kept apart: a recent sign-in there still rules it out.
/// </summary>
public sealed partial class ExactSignIns(ISignInActivityDirectory directory, TimeProvider timeProvider, ILogger<ExactSignIns> logger)
{
    public const int Parallelism = 4;

    public static readonly TimeSpan EachTimeout = TimeSpan.FromSeconds(5);

    public static readonly TimeSpan OverallTimeout = TimeSpan.FromSeconds(30);

    private static readonly string[] LastLogon = ["lastLogon"];

    /// <param name="LastSignIns">Per objectGUID, every DC's newest lastLogon (null: never on any), for the candidates every DC answered for.</param>
    /// <param name="Note">Why some or all candidates stay approximate, for the admin.</param>
    public sealed record Result(IReadOnlyDictionary<Guid, DateTimeOffset?> LastSignIns, string? Note)
    {
        /// <summary>
        /// Per objectGUID, the newest lastLogon of the DCs that answered, for candidates some DC didn't answer for (and some
        /// sign-in was found): a lower bound of the real last sign-in, never an exact one.
        /// </summary>
        public IReadOnlyDictionary<Guid, DateTimeOffset> Partial { get; init; } = new Dictionary<Guid, DateTimeOffset>();

        /// <summary>How many candidates some DC didn't answer for.</summary>
        public int Unanswered { get; init; }
    }

    /// <summary>Why <paramref name="count"/> candidates stay approximate after some DC didn't answer for them.</summary>
    public static string UnansweredNote(int count) =>
        $"{count:N0} of these accounts couldn't be checked on every domain controller (one didn't answer, or doesn't have the account yet), so their sign-ins are approximate.";

    /// <param name="localRead">Whether the entries hold the broker's own DC's lastLogon; false when the broker policy hides it from the admin, and then no DC is asked.</param>
    public async Task<Result> ReadAsync(IReadOnlyList<StaleCandidate> candidates, bool localRead, int budget, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(candidates);
        var known = new Dictionary<Guid, DateTimeOffset?>();
        var partial = new Dictionary<Guid, DateTimeOffset>();
        if (candidates.Count == 0)
        {
            return new Result(known, null);
        }

        // The broker policy hides lastLogon from this admin: it isn't fetched another way either.
        if (!localRead)
        {
            return new Result(known, "The broker policy hides lastLogon, so sign-ins are the approximate ones (lastLogonTimestamp, up to 14 days behind).");
        }

        DomainControllerList? list;
        try
        {
            list = await directory.ListDomainControllersAsync(cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogNoDomainControllers(logger, ex);
            list = null;
        }

        if (list is not { Items.Count: > 0 })
        {
            return new Result(known, "SHIP couldn't list the domain controllers, so sign-ins are the approximate ones (lastLogonTimestamp).");
        }

        var local = list.Items.FirstOrDefault(dc => dc.IsLocal);
        var ask = list.Items.Where(dc => dc != local).ToList();
        if (ask.Count == 0)
        {
            foreach (var candidate in candidates)
            {
                known[candidate.Item.Id] = LocalLastLogon(candidate);
            }

            return new Result(known, null);
        }

        if ((long)candidates.Count * ask.Count > budget)
        {
            return new Result(known,
                $"Asking every domain controller about {candidates.Count:N0} accounts would take too long, so sign-ins are the approximate ones (lastLogonTimestamp, up to 14 days behind). Narrow the list down for exact ones.");
        }

        var started = timeProvider.GetTimestamp();
        var unanswered = 0;
        using var gate = new SemaphoreSlim(Parallelism, Parallelism);
        var lookups = candidates.Select(async candidate =>
        {
            await gate.WaitAsync(cancellationToken);
            try
            {
                var left = OverallTimeout - timeProvider.GetElapsedTime(started);
                if (left <= TimeSpan.Zero)
                {
                    Interlocked.Increment(ref unanswered);
                    return;
                }

                var id = candidate.Item.Id;
                var answers = await DomainControllerCalls.RunAsync(ask, (dc, _, ct) => directory.ReadSignInAttributesAsync(dc, id, LastLogon, ct),
                    Parallelism, EachTimeout, left, timeProvider, cancellationToken);
                DateTimeOffset? newest = local is null ? null : LocalLastLogon(candidate);
                foreach (var answer in answers.Where(answer => answer.Problem is null && answer.Result is not null))
                {
                    if (AdminLockoutActions.FileTime(answer.Result!, "lastLogon") is { } time && (newest is null || time > newest))
                    {
                        newest = time;
                    }
                }

                var complete = answers.All(answer => answer.Problem is null && answer.Result is not null);
                if (!complete)
                {
                    Interlocked.Increment(ref unanswered);
                }

                lock (known)
                {
                    if (complete)
                    {
                        known[id] = newest;
                    }
                    else if (newest is { } some)
                    {
                        partial[id] = some;
                    }
                }
            }
            finally
            {
                gate.Release();
            }
        }).ToList();
        await Task.WhenAll(lookups);
        return new Result(known, unanswered == 0 ? null : UnansweredNote(unanswered)) { Partial = partial, Unanswered = unanswered };
    }

    private static DateTimeOffset? LocalLastLogon(StaleCandidate candidate) => AdminObjectText.FileTime(candidate.Entry.Number("lastLogon"));

    [LoggerMessage(EventId = 7658, Level = LogLevel.Warning, Message = "Stale accounts: the domain controllers couldn't be listed, so sign-ins are approximate.")]
    private static partial void LogNoDomainControllers(ILogger logger, Exception exception);
}
