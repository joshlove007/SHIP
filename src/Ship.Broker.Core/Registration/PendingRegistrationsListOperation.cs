using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Recovery;
using Ship.Channel;

namespace Ship.Broker.Core.Registration;

/// <summary><see cref="AdminRegistrationOperations.List"/>: the accounts waiting for approval, as the admin can see them.</summary>
public sealed class PendingRegistrationsListOperation(
    AdminGate gate, IAdminDirectory directory, IRecoveryDirectory recovery, IOptionsMonitor<RegistrationPolicy> policy) : IBrokerOperation
{
    public string Name => AdminRegistrationOperations.List;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminPendingRegistrationsRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        // Read page by page: old accounts that still match the search but aren't waiting mustn't crowd out new requests.
        var waiting = new List<AdminPendingRegistration>();
        var more = false;
        for (var page = 0; ; page++)
        {
            var found = await directory.SearchUsersAsync(
                admin.Account, new AdminUserSearch(string.Empty, PendingRegistrations.Filter, page, PendingRegistrations.MaxListed), cancellationToken);
            // The search's answer is checked, not trusted: each account is read again and listed only while it's still waiting.
            foreach (var candidate in found.Users.Where(user => !user.Enabled))
            {
                if (await directory.GetUserAsync(admin.Account, AdminTarget.FromGuid(candidate.Id), cancellationToken) is not { } user ||
                    !PendingRegistrations.IsPending(user, policy.CurrentValue.CreateIn))
                {
                    continue;
                }

                if (waiting.Count == PendingRegistrations.MaxListed)
                {
                    more = true;
                    break;
                }

                // Read with the broker's rights, like the flags on a user's page: it helps decide who this is.
                var contact = await recovery.FindRecoveryAccountBySidAsync(user.Summary.Sid, cancellationToken);
                waiting.Add(new AdminPendingRegistration(
                    user.Summary.Id, user.Summary.DisplayName, user.Summary.SamAccountName, user.Summary.UserPrincipalName,
                    contact?.RecoveryEmail, user.Created, user.Summary.OrganizationalUnit));
            }

            if (more || !found.HasMore)
            {
                break;
            }

            if ((page + 1) * PendingRegistrations.MaxListed >= AdminSearchUsersOperation.MaxScannedResults)
            {
                more = true;
                break;
            }
        }

        return BrokerResponse.Ok(request.Id, new AdminPendingRegistrationList(
            [.. waiting.OrderBy(account => account.Created)], more, policy.CurrentValue.RequireApproval));
    }
}
