using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLockout;

/// <summary>
/// <see cref="AdminLockoutOperations.SignIns"/>: a user's last sign-in, bad passwords and lockout time as each domain controller
/// has them. lastLogon, badPwdCount and badPasswordTime aren't replicated, so every DC is asked, eight at a time and each for
/// a few seconds; a DC that doesn't answer is shown as such and the rest still are. The user is read as the admin first; the
/// DCs are asked with the broker's rights, for these attributes only (none of them confidential), and never for one the
/// broker policy hides.
/// </summary>
public sealed class AdminSignInActivityOperation(AdminLockoutActions actions) : IBrokerOperation
{
    private const string Action = "reading sign-ins across domain controllers";

    public const int Parallelism = 8;

    public static readonly TimeSpan EachTimeout = TimeSpan.FromSeconds(5);

    public static readonly TimeSpan OverallTimeout = TimeSpan.FromSeconds(20);

    public static IReadOnlyList<string> Attributes { get; } = ["lastLogon", "lastLogonTimestamp", "badPwdCount", "badPasswordTime", "lockoutTime"];

    public string Name => AdminLockoutOperations.SignIns;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminUserRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (entered, refusal) = await actions.EnterAsync(request, input.Session, input.Target, Action, recordTarget: false, cancellationToken);
        if (entered is null)
        {
            return refusal!;
        }

        if (await actions.DomainControllersAsync(cancellationToken) is not { } domainControllers)
        {
            return actions.Refuse(request, entered.Admin, Action, entered.Label, AdminLockoutErrorCodes.DomainControllersUnknown,
                "SHIP couldn't find this domain's domain controllers. The broker's event log may say why.", "the domain controllers couldn't be listed");
        }

        var attributes = actions.Rules.Without(Attributes);
        var hidden = Attributes.Where(name => !attributes.Contains(name, StringComparer.OrdinalIgnoreCase)).ToList();
        var id = entered.User.Summary.Id;
        var answers = attributes.Count == 0
            ? [.. domainControllers.Items.Select(dc => new DomainControllerCalls.Answer<IReadOnlyDictionary<string, string>?>(dc, new Dictionary<string, string>(), null))]
            : await DomainControllerCalls.RunAsync(
                domainControllers.Items,
                (dc, _, ct) => actions.Directory.ReadSignInAttributesAsync(dc, id, attributes, ct),
                Parallelism, EachTimeout, OverallTimeout, actions.Time, cancellationToken);

        var rows = new List<AdminDomainControllerSignIn>();
        DateTimeOffset? lastLogonTimestamp = null;
        foreach (var answer in answers)
        {
            var isPdc = domainControllers.PdcKnown && answer.DomainController.IsPdc;
            if (answer.Problem is { } problem)
            {
                actions.Unanswered(entered, answer.DomainController, answer.Error is { } error ? $"{problem} ({error.GetType().Name}: {error.Message})" : problem);
                rows.Add(new AdminDomainControllerSignIn(answer.DomainController.Name, isPdc, problem, null, null, null, null));
                continue;
            }

            if (answer.Result is not { } values)
            {
                rows.Add(new AdminDomainControllerSignIn(answer.DomainController.Name, isPdc,
                    "It doesn't have this user yet (replication may be behind).", null, null, null, null));
                continue;
            }

            if (AdminLockoutActions.FileTime(values, "lastLogonTimestamp") is { } timestamp && (lastLogonTimestamp is null || timestamp > lastLogonTimestamp))
            {
                lastLogonTimestamp = timestamp;
            }

            rows.Add(new AdminDomainControllerSignIn(
                answer.DomainController.Name,
                isPdc,
                null,
                AdminLockoutActions.FileTime(values, "lastLogon"),
                AdminLockoutActions.Number(values, "badPwdCount"),
                AdminLockoutActions.FileTime(values, "badPasswordTime"),
                AdminLockoutActions.FileTime(values, "lockoutTime")));
        }

        var newest = rows.Where(row => row.LastLogon is not null).MaxBy(row => row.LastLogon);
        actions.ReadSignIns(entered, rows.Count, rows.Count(row => row.Problem is not null));
        return BrokerResponse.Ok(request.Id, new AdminSignInActivity(
            id,
            newest?.LastLogon,
            newest?.Name,
            lastLogonTimestamp,
            rows,
            domainControllers.More,
            hidden,
            entered.Policy.LookbackHours));
    }
}
