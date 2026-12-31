using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary><see cref="SettingsOperations.Get"/>: the settings and their values, for admins only.</summary>
public sealed class SettingsGetOperation(AdminGate gate, SettingsService settings) : IBrokerOperation
{
    public string Name => SettingsOperations.Get;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SettingsGetRequest>(request, out var input) || input.Section is { Length: > 100 })
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        // The Directory admin settings (who is an admin, and this very switch) always need a fresh sign-in, so that section's editors
        // unlock by the strict time; the others by the one the policy asks for.
        var until = string.Equals(input.Section, AdminPolicy.SectionName, StringComparison.OrdinalIgnoreCase)
            ? gate.StrictRecentSignInUntil(admin.Ticket)
            : gate.RecentSignInUntil(admin.Ticket);
        return settings.Describe(input.Section, until) is { } overview
            ? BrokerResponse.Ok(request.Id, overview)
            : BrokerResponse.Fail(request.Id, SettingsErrorCodes.UnknownSection, "This broker doesn't have that settings section. Reload the page.");
    }
}
