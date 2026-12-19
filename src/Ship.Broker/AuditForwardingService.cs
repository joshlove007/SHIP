using Ship.Broker.Core.Observability;

namespace Ship.Broker;

/// <summary>Sends audit events to the syslog server in the background for as long as the service runs (<c>AuditForwarding</c> in policy.json).</summary>
internal sealed class AuditForwardingService(AuditForwarder forwarder) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => forwarder.RunAsync(stoppingToken);
}