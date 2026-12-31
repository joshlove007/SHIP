using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordPolicies;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;

namespace Ship.Broker.Core.Family;

/// <summary>
/// <see cref="FamilyOperations.Mine"/>: the signed-in parent's kids, each checked in full (names them as a parent, inside the
/// kids' OUs, not protected, an admin or on the helpdesk). Kids that fail a check are left out without a word.
/// </summary>
public sealed class FamilyMineOperation(FamilyActions actions, ResultantPasswordRules resultant, PasswordQualityChecker quality) : IBrokerOperation
{
    /// <summary>The most kids one parent sees.</summary>
    public const int MaxShown = 20;

    public string Name => FamilyOperations.Mine;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var gate = actions.Gate;
        var (parent, refusal) = await gate.EnterAsync(request, input, asAdmin: false, cancellationToken);
        if (parent is null)
        {
            return refusal!;
        }

        var policy = gate.Policy;
        if (gate.Zone(policy) is not { } zone)
        {
            return BrokerResponse.Fail(request.Id, FamilyErrorCodes.Disabled, "The family time zone in Settings isn't one this server knows.");
        }

        if (actions.ReadState() is not { } state)
        {
            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.BrokerError, FamilyActions.StateUnreadableMessage);
        }

        var (found, more) = await actions.Kids.SearchAsync(policy, parent.Account, cancellationToken);
        var now = gate.Time.GetUtcNow();
        var kids = new List<FamilyKid>();
        var truncated = more;
        foreach (var kid in found.Where(kid => FamilyKids.IsParentOf(kid, parent.Account) && FamilyKids.InKidOus(kid.Entry.DistinguishedName, policy)))
        {
            using var item = AuditScope.Item();
            if (await actions.Kids.RefusalAsync(kid, policy, cancellationToken) is not null)
            {
                continue;
            }

            if (kids.Count >= MaxShown)
            {
                truncated = true;
                break;
            }

            // The kid's own rules (their fine-grained policy or the domain's), read with the broker's rights and never named, and SHIP's.
            var account = new DirectoryAccount(kid.Sid, kid.SamAccountName, kid.SamAccountName, kid.DisplayName, kid.Entry.DistinguishedName, !kid.Disabled, kid.Id);
            var rules = (await resultant.ForAsync(account, cancellationToken)).Policy;
            if (quality.Rules is { HasRules: true } shipRules)
            {
                rules = rules with { Quality = shipRules.Describe() };
            }

            kids.Add(FamilyActions.View(kid, state.Kids.GetValueOrDefault(kid.Id), policy, zone, now, admin: false) with { PasswordRules = rules });
        }

        return BrokerResponse.Ok(request.Id, new FamilyView(
            [.. kids.OrderBy(kid => kid.DisplayName, StringComparer.CurrentCultureIgnoreCase)],
            Schedules(policy),
            policy.MaxExtension,
            zone.DisplayName,
            PasswordPolicyFound: await actions.Kids.PasswordPolicyAsync(policy, cancellationToken) is not null,
            gate.HasRecentSignIn(parent, policy) ? parent.Ticket.RecentSignInUntil(ConfirmGroup.Family, policy.MaxSignInAge) : null,
            truncated));
    }

    internal static IReadOnlyList<FamilySchedule> Schedules(FamilyPolicy policy) =>
        [.. policy.Schedules.Where(schedule => schedule is not null).Select(schedule => new FamilySchedule(schedule.Name.Trim(), schedule.Describe()))];
}
