using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordPolicies;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminAccountOperations.PasswordRules"/>: the rules a new password for one user must meet, for the reset dialog's
/// checklist. A fine-grained password policy (msDS-ResultantPSO) that applies to the user wins over the domain's rules; it's
/// read as the admin, who by default can only read policies if they're a domain admin, and when they can't, the domain's
/// rules are shown with a note (the domain controller checks the real ones either way). Also says where a reset notice would
/// go. Where the console can't act as the admin (direct LDAP mode), it's the domain's rules. SHIP's own password rules come
/// on top, as the other password forms get them, so the checklist and the
/// Generate button follow them too.
/// </summary>
public sealed partial class AdminPasswordRulesOperation(
    AdminGate gate, AdminActions actions, AdminObjects objects, IAccountDirectory directory, AdminResetNotice notice, PasswordQualityChecker quality,
    ILogger<AdminPasswordRulesOperation> logger) : IBrokerOperation
{
    private const string ResultantPso = PasswordSettingsText.Resultant;

    public string Name => AdminAccountOperations.PasswordRules;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminUserRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (await actions.ReadUserAsync(admin, target, cancellationToken) is not { } user)
        {
            return AdminActions.NotFound(request);
        }

        var domain = await directory.GetPasswordPolicyAsync(cancellationToken);
        var (policy, name, id, unreadable) = objects.IsAvailable ? await FineGrainedAsync(admin, user, domain, cancellationToken) : (domain, null, null, false);
        if (quality.Rules is { HasRules: true } rules)
        {
            policy = policy with { Quality = rules.Describe() };
        }

        return BrokerResponse.Ok(request.Id, new AdminPasswordRules(policy, name, unreadable, await notice.AddressAsync(user, cancellationToken), id));
    }

    private async Task<(PasswordPolicy Policy, string? Name, Guid? Id, bool Unreadable)> FineGrainedAsync(
        AdminSession admin, AdminUserDetails user, PasswordPolicy domain, CancellationToken cancellationToken)
    {
        try
        {
            var entry = await objects.Directory.ReadAsync(admin.Account, AdminTarget.FromGuid(user.Summary.Id), objects.Rules.Without([ResultantPso]), 1, cancellationToken);
            if (entry?.Text(ResultantPso) is not { } value)
            {
                return (domain, null, null, false);
            }

            var link = AdminObjectText.ParseLink(value);
            var pso = link.Id is { } id ? await objects.Directory.ReadAsync(admin.Account, AdminTarget.FromGuid(id), objects.Rules.Without(PasswordSettingsText.PasswordRuleAttributes), AdminObjects.MaxValues, cancellationToken) : null;
            if (pso is null || !PasswordSettingsText.IsPasswordSettings(pso) || PasswordSettingsText.PasswordRules(pso) is not { } policy)
            {
                return (domain, null, link.Id, true);
            }

            return (policy, pso.Text("name") ?? link.Name, link.Id, false);
        }
#pragma warning disable CA1031 // The checklist is advice; the domain controller checks the real rules, so the dialog still opens.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogUnreadable(logger, ex, admin.Account.SamAccountName, user.Summary.SamAccountName);
            return (domain, null, null, true);
        }
    }

    [LoggerMessage(EventId = 7407, Level = LogLevel.Warning, Message = "Admin {Admin}: the fine-grained password policy of {Account} couldn't be read, so the reset dialog shows the domain's rules.")]
    private static partial void LogUnreadable(ILogger logger, Exception exception, string admin, string account);
}
