using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Observability;

/// <summary>
/// "Send test event" on the Audit forwarding settings: sends one test message with the saved settings, on a connection of
/// its own, and reports how it went. It changes nothing and isn't an audit event itself (only that an admin sent it is: 8304).
/// </summary>
public sealed partial class AuditForwardingTestAction(AuditForwarder forwarder, TimeProvider time, ILogger<AuditForwardingTestAction> logger) : ISettingsAction
{
    public const string Key = "send-test-event";
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(20);

    public string Section => AuditForwardingPolicy.SectionName;

    public SettingsActionInfo Info { get; } = new(
        Key, "Send test event", "Sends one test message to the syslog server with the saved settings, so you can check them. Nothing else happens.");

    public async Task<SettingsActionResult> RunAsync(AdminSession admin, string? input, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        var name = admin.Account.SamAccountName;
        if (forwarder.Policy is not { } current)
        {
            LogFailed(logger, name, "the Audit forwarding settings can't be used");
            return new SettingsActionResult(false, "The saved Audit forwarding settings can't be used. Fix them first.");
        }

        if (string.IsNullOrWhiteSpace(current.Host))
        {
            LogFailed(logger, name, "no server is saved");
            return new SettingsActionResult(false, "Save the syslog server first.");
        }

        var target = current.Target;
        var test = new AuditEvent(
            time.GetUtcNow(),
            AuditForwarder.TestEventId,
            AuditSeverity.Information,
            $"Test message from SHIP on {Environment.MachineName}, sent by {name} from Settings. Nothing was changed.",
            SettingsOperations.RunAction,
            name,
            admin.Account.Sid,
            ClientAddress: admin.ClientAddress,
            Outcome: "test");
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(Timeout);
            await forwarder.SendTestAsync(target, current.Facility, test, timeout.Token);
        }
        catch (SyslogSendException ex)
        {
            LogFailed(logger, name, $"{target}: {ex.Message}");
            return new SettingsActionResult(false, $"Sending to {target} failed: {ex.Message}.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            LogFailed(logger, name, $"{target}: the server didn't answer in time");
            return new SettingsActionResult(false, $"Sending to {target} failed: the server didn't answer in time.");
        }

        LogSent(logger, name, target);
        return new SettingsActionResult(true, target.Protocol == SyslogProtocol.Udp
            ? $"Sent to {target}. UDP can't tell whether it arrived, so check the server for event {AuditForwarder.TestEventId}."
            : $"Sent to {target}. Look for event {AuditForwarder.TestEventId} on the server.");
    }

    [LoggerMessage(EventId = 8304, Level = LogLevel.Information, Message = "Admin {Admin} sent a test event to the syslog server {Server}.")]
    private static partial void LogSent(ILogger logger, string admin, SyslogTarget server);

    [LoggerMessage(EventId = 8305, Level = LogLevel.Warning, Message = "Test event refused for {Admin}: {Reason}.")]
    private static partial void LogFailed(ILogger logger, string admin, string reason);
}
