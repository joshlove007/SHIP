using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLockout;

/// <summary>
/// <see cref="AdminLockoutOperations.FindSources"/>: where a user's failed sign-ins and lockouts come from, from the Security
/// log of the PDC emulator (or every DC, with AdminLockout:AllDomainControllers). Only admins whose own Windows logon may read
/// the Security log (Event Log Readers or Administrators) get anything; SHIP refuses when it can't tell. The query asks only for
/// events 4740, 4771, 4776 and 4625 about this user in the chosen hours, newest first, at most AdminLockout:MaxEvents in all,
/// within <see cref="TimeLimit"/>; at most <see cref="MaxConcurrentSearches"/> searches run at once. Each search is recorded
/// (event 7620).
/// </summary>
public sealed class AdminLockoutSourcesOperation(AdminLockoutActions actions) : IBrokerOperation, IDisposable
{
    private const string Action = "searching where lockouts come from";

    public const int MaxConcurrentSearches = 2;

    public const int Parallelism = 4;

    /// <summary>
    /// How long one search reads the logs; what it found by then is shown, marked as cut short. A full 2 GB Security log takes
    /// a DC about 15 seconds to scan, whatever the query, so there's room for twice that.
    /// </summary>
    public static readonly TimeSpan TimeLimit = TimeSpan.FromSeconds(30);

    /// <summary>How much longer a DC may take to stop reading before SHIP stops waiting for it.</summary>
    public static readonly TimeSpan Grace = TimeSpan.FromSeconds(5);

    /// <summary>What's left of the request's lifetime for the answer to reach the portal.</summary>
    public static readonly TimeSpan AnswerMargin = TimeSpan.FromSeconds(5);

    private readonly SemaphoreSlim _slots = new(MaxConcurrentSearches, MaxConcurrentSearches);

    public string Name => AdminLockoutOperations.FindSources;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        var received = actions.Time.GetTimestamp();
        if (!BrokerRequests.TryRead<AdminLockoutSearchRequest>(request, out var input) || input.Hours is < 1 or > 168)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (entered, refusal) = await actions.EnterAsync(request, input.Session, input.Target, Action, recordTarget: true, cancellationToken);
        if (entered is null)
        {
            return refusal!;
        }

        BrokerResponse Refuse(string code, string message, string reason) =>
            actions.Refuse(request, entered.Admin, Action, entered.Label, code, message, reason);

        switch (await actions.Directory.SecurityLogAccessAsync(entered.Admin.Account, cancellationToken))
        {
            case SecurityLogAccess.Allowed:
                break;
            case SecurityLogAccess.Denied:
                return Refuse(AdminLockoutErrorCodes.SecurityLogDenied,
                    "Reading the Security log needs membership of Event Log Readers (or Administrators) in Active Directory, and you aren't in either. A domain admin can add you to Event Log Readers.",
                    "the admin isn't in Event Log Readers or Administrators");
            default:
                return Refuse(AdminLockoutErrorCodes.SecurityLogDenied,
                    "SHIP can't tell whether you're in Event Log Readers or Administrators, which reading the Security log needs, so it doesn't read it.",
                    "whether the admin may read the Security log couldn't be told");
        }

        if (await actions.DomainControllersAsync(cancellationToken) is not { } found)
        {
            return Refuse(AdminLockoutErrorCodes.DomainControllersUnknown,
                "SHIP couldn't find this domain's domain controllers. The broker's event log may say why.", "the domain controllers couldn't be listed");
        }

        var policy = entered.Policy;
        IReadOnlyList<DomainController> targets = policy.AllDomainControllers ? found.Items : [.. found.Items.Where(dc => found.PdcKnown && dc.IsPdc)];
        if (targets.Count == 0)
        {
            return Refuse(AdminLockoutErrorCodes.DomainControllersUnknown,
                "SHIP couldn't tell which domain controller is the PDC emulator, where lockouts are recorded. Turning on \"Search every domain controller\" reads them all.",
                "the PDC emulator couldn't be found");
        }

        if (!await _slots.WaitAsync(0, cancellationToken))
        {
            return Refuse(AdminLockoutErrorCodes.Busy, "Other lockout searches are running. Try again in a moment.", "too many searches at once");
        }

        try
        {
            return await SearchAsync(request, received, entered, targets, found.PdcKnown, policy.AllDomainControllers && found.More,
                Math.Min(input.Hours ?? policy.LookbackHours, policy.LookbackHours), cancellationToken);
        }
        finally
        {
            _slots.Release();
        }
    }

    private async Task<BrokerResponse> SearchAsync(
        BrokerRequest request, long received, AdminLockoutActions.Entered entered, IReadOnlyList<DomainController> targets, bool pdcKnown, bool moreDomainControllers, int hours,
        CancellationToken cancellationToken)
    {
        var user = entered.User.Summary;
        var to = actions.Time.GetUtcNow();
        var from = to.AddHours(-hours);
        var query = LockoutQuery.Structured(LockoutQuery.XPath(LockoutQuery.Names(user.SamAccountName, user.UserPrincipalName), user.Sid, to - from));
        var maxEvents = entered.Policy.MaxEvents;
        var shares = Shares(maxEvents, targets.Count);
        var shareOf = targets.Select((dc, index) => (dc.Name, Share: shares[index])).ToDictionary(item => item.Name, item => item.Share, StringComparer.OrdinalIgnoreCase);
        var waited = Waited(request.ExpiresAt - request.IssuedAt, actions.Time.GetElapsedTime(received));
        var answers = await DomainControllerCalls.RunAsync(
            targets,
            (dc, left, ct) => actions.Directory.ReadSecurityLogAsync(entered.Admin.Account, dc, query, shareOf[dc.Name], ReadingTime(left), ct),
            Parallelism, waited, waited, actions.Time, cancellationToken);

        var logs = new List<AdminLockoutLogRead>();
        var attempts = new List<LockoutAttempt>();
        var read = 0;
        var truncated = false;
        foreach (var answer in answers)
        {
            var dc = answer.DomainController;
            var isPdc = pdcKnown && dc.IsPdc;
            if (answer.Result is not { } result)
            {
                actions.LogUnreadable(entered, dc, answer.Error is { } error ? $"{answer.Problem} ({error.GetType().Name}: {error.Message})" : answer.Problem!);
                logs.Add(new AdminLockoutLogRead(dc.Name, isPdc, 0, false, answer.Problem));
                continue;
            }

            var share = shareOf[dc.Name];
            var events = result.Events.Take(share).ToList();
            var cut = result.Truncated || result.Events.Count > share;
            truncated |= cut;
            read += events.Count;
            var problem = result.Status switch
            {
                SecurityLogStatus.Read => null,
                SecurityLogStatus.AccessDenied => "Its Security log refused access.",
                SecurityLogStatus.Unreachable => "It couldn't be reached.",
                _ => "Its Security log couldn't be read.",
            };
            if (problem is not null || cut)
            {
                actions.LogUnreadable(entered, dc, (problem ?? "it stopped at the most events or the time limit") + (result.Problem is { } detail ? $" ({detail})" : string.Empty));
            }

            var matched = events
                .Where(item => LockoutQuery.IsAbout(item, user.SamAccountName, user.UserPrincipalName, user.Sid))
                .Select(item => LockoutSources.Classify(item, dc.Name))
                .OfType<LockoutAttempt>()
                .Where(attempt => attempt.Time >= from)
                .ToList();
            attempts.AddRange(matched);
            logs.Add(new AdminLockoutLogRead(dc.Name, isPdc, matched.Count, cut, problem));
        }

        // Fail closed: when every log said no, the admin is told they can't read it, not that nothing happened.
        if (answers.All(answer => answer.Result?.Status == SecurityLogStatus.AccessDenied))
        {
            return actions.Refuse(request, entered.Admin, Action, entered.Label, AdminLockoutErrorCodes.SecurityLogDenied,
                "The domain controllers refused to let you read their Security log. Reading it needs membership of Event Log Readers (or Administrators).",
                "every Security log read was denied");
        }

        var (sources, more) = LockoutSources.Group(attempts, [.. targets.Select(dc => dc.Name)]);
        actions.Searched(entered, hours, targets.Select(dc => dc.Name), read, sources.Count + more, truncated);
        return BrokerResponse.Ok(request.Id, new AdminLockoutReport(user.Id, hours, from, to, sources, more, logs, read, truncated, maxEvents, moreDomainControllers));
    }

    /// <summary>
    /// <paramref name="maxEvents"/> shared out between <paramref name="count"/> DCs, so a busy DC can't use up what the others
    /// may read: the quotient each, and one more for the first DCs (the PDC emulator comes first) until the remainder is used,
    /// so the shares add up to exactly <paramref name="maxEvents"/>.
    /// </summary>
    internal static int[] Shares(int maxEvents, int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        var (quotient, remainder) = Math.DivRem(maxEvents, count);
        return [.. Enumerable.Range(0, count).Select(index => quotient + (index < remainder ? 1 : 0))];
    }

    /// <summary>How long a DC may read, given how long SHIP waits for it: the grace less, so it stops reading and answers in time.</summary>
    internal static TimeSpan ReadingTime(TimeSpan waited) => waited - Grace > TimeSpan.FromSeconds(1) ? waited - Grace : TimeSpan.FromSeconds(1);

    /// <summary>
    /// How long SHIP waits for the DCs: <see cref="TimeLimit"/> and <see cref="Grace"/>, but never more than what's left of
    /// the request's <paramref name="lifetime"/> after the <paramref name="spent"/> time and <see cref="AnswerMargin"/>, so
    /// the answer still reaches the portal. Both ends of the lifetime are the portal's clock, so a broker clock that differs
    /// (which the replay guard allows) doesn't shorten it. Zero when nothing is left: no DC is read then.
    /// </summary>
    internal static TimeSpan Waited(TimeSpan lifetime, TimeSpan spent)
    {
        var full = TimeLimit + Grace;
        var left = lifetime - spent - AnswerMargin;
        return left >= full ? full : left > TimeSpan.Zero ? left : TimeSpan.Zero;
    }

    public void Dispose() => _slots.Dispose();
}
