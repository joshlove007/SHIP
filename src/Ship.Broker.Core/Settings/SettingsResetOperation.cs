using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary><see cref="SettingsOperations.Reset"/>: puts one section back to its defaults, for admins who signed in recently.</summary>
public sealed class SettingsResetOperation(AdminGate gate, SettingsService settings, AdminAccountLocks locks) : IBrokerOperation
{
    public string Name => SettingsOperations.Reset;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SettingsResetRequest>(request, out var input) ||
            string.IsNullOrWhiteSpace(input.Section) || input.Section.Length > 100 || input.Version is null)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (!gate.HasRecentSignIn(admin))
        {
            settings.RecordRefusal(admin, input.Section, $"signed in {admin.Ticket.IssuedAt:u}, longer ago than the policy allows for changes");
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, "Changing settings needs a recent sign-in. Sign in again to continue.");
        }

        // Like saving it: the Admin section is reset under the admin-group lock (see AdminAccountLocks).
        using var held = string.Equals(input.Section.Trim(), AdminPolicy.SectionName, StringComparison.OrdinalIgnoreCase)
            ? await locks.EnterAdminGroupAsync(admin, cancellationToken)
            : null;
        return await settings.ResetAsync(request, admin, input, cancellationToken);
    }
}