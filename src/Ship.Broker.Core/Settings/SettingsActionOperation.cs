using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary><see cref="SettingsOperations.RunAction"/>: one of a section's actions (such as a test email), for admins only.</summary>
public sealed class SettingsActionOperation(AdminGate gate, SettingsService settings) : IBrokerOperation
{
    public string Name => SettingsOperations.RunAction;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SettingsActionRequest>(request, out var input) ||
            string.IsNullOrWhiteSpace(input.Section) || string.IsNullOrWhiteSpace(input.Action) ||
            input.Input is { Length: > SettingsActionRequest.MaxInputLength } || input.Input?.Any(char.IsControl) == true)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        return admin is null ? refusal! : await settings.RunActionAsync(request, admin, input, cancellationToken);
    }
}
