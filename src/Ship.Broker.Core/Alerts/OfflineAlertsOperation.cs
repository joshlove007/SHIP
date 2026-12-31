using Microsoft.Extensions.Options;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Alerts;

/// <summary><see cref="AdminAlertOperations.Offline"/>: the portal keeps this to use while the broker can't be reached.</summary>
public sealed class OfflineAlertsOperation(IOptionsMonitor<AdminAlertsPolicy> policy, AdminAlerts alerts) : IBrokerOperation
{
    public string Name => AdminAlertOperations.Offline;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
        Task.FromResult(BrokerResponse.Ok(request.Id,
            policy.CurrentOrNull() is { BrokerOffline: true } current && !string.IsNullOrWhiteSpace(current.WebhookUrl) && alerts.WebhookSecret is { } secret
                ? new OfflineAlertSettings(current.WebhookUrl, secret, current.AllowPrivateNetwork)
                : new OfflineAlertSettings()));
}
