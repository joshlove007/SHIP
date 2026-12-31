using System.Net.WebSockets;
using Microsoft.Extensions.Options;
using Ship.Broker.Core;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Entra;
using Ship.Broker.Core.Sessions;
using Ship.Broker.Linux.Pairing;
using Ship.Channel;

namespace Ship.Broker.Linux;

/// <summary>What the host found before it started, for the service to report (the same two events as the Windows service).</summary>
internal sealed record BrokerStartup(string? PolicyError);

/// <summary>
/// Keeps the outbound connection to the SHIP portal open, reconnecting with backoff, and serves its requests. The same loop and
/// the same events (3002 to 3006, 1107) as the Windows service, with its words changed for a folder instead of a certificate store.
/// </summary>
internal sealed partial class BrokerService(
    BrokerChannelClient client,
    BrokerFolder folder,
    BrokerStartup startup,
    BrokerHello hello,
    IOptionsMonitor<EntraSignInPolicy> entraSignIn,
    AuthenticatorKeyCheck authenticatorKey,
    ITicketKey ticketKey,
    ILogger<BrokerService> logger) : BackgroundService
{
    // Shorter than the Windows service's 30 seconds: in a container, "start it, then pair it" shouldn't make anyone wait.
    internal static readonly TimeSpan NotEnrolledPollInterval = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan MaxBackoff = TimeSpan.FromMinutes(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (startup.PolicyError is { } policyError)
        {
            LogPolicyUnreadable(logger, folder.PolicyPath, policyError);
        }

        // A policy that can't be read is already reported (3006 or 8007); it mustn't stop the service from starting.
        if (entraSignIn.CurrentOrNull() is { Enabled: true, ConfigurationProblem: { } entraProblem })
        {
            LogEntraSignInUnusable(logger, entraProblem);
        }

        authenticatorKey.AtStart();
        try
        {
            // Reads (or makes) the session ticket key now, so its events are written at start rather than at the first sign-in.
            _ = ticketKey.Keys;
        }
        catch (InvalidOperationException)
        {
            // Event 5233 says why; sign-in and sessions refuse until the file can be read, and the next request tries again.
        }

        var backoff = TimeSpan.FromSeconds(1);
        var warnedNotEnrolled = false;
        var identity = new BrokerIdentity(folder);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                // Read on every attempt so a new pairing is picked up without restarting the broker.
                var settings = BrokerSettings.Load(folder);
                if (settings is null)
                {
                    if (!warnedNotEnrolled)
                    {
                        LogNotEnrolled(logger, folder.BrokerSettingsPath);
                        warnedNotEnrolled = true;
                    }

                    await Task.Delay(NotEnrolledPollInterval, stoppingToken);
                    continue;
                }

                warnedNotEnrolled = false;
                using var certificate = identity.Find(settings.CertificateThumbprint);
                if (certificate is null)
                {
                    LogCertificateMissing(logger, settings.CertificateThumbprint, identity.Path);
                    await Task.Delay(MaxBackoff, stoppingToken);
                    continue;
                }

                try
                {
                    WebSocket socket;
                    // A host that accepts TCP but never finishes the TLS handshake would otherwise stall the broker forever.
                    using (var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
                    {
                        connectTimeout.CancelAfter(ConnectTimeout);
                        socket = await BrokerChannelClient.ConnectAsync(settings.ChannelUrl, settings.PortalFingerprint, certificate, enrollmentCode: null, connectTimeout.Token);
                    }

                    using (socket)
                    {
                        backoff = TimeSpan.FromSeconds(1);
                        await client.RunSessionAsync(socket, hello, stoppingToken);
                    }

                    LogDisconnected(logger);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    LogConnectFailed(logger, settings.ChannelUrl, ex.Message, backoff.TotalSeconds);
                }

                await Task.Delay(backoff, stoppingToken);
                backoff = TimeSpan.FromTicks(Math.Min(backoff.Ticks * 2, MaxBackoff.Ticks));
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException or System.Security.Cryptography.CryptographicException)
            {
                // broker.json or identity.pfx can't be read or isn't what it should be: say so, and look again later rather than stop.
                LogSettingsUnreadable(logger, folder.Path, ex.Message);
                await Task.Delay(MaxBackoff, stoppingToken);
            }
        }
    }

    [LoggerMessage(EventId = 3006, Level = LogLevel.Error, Message = "{PolicyPath} can't be read, so every feature that reads the policy refuses until it's fixed (saving the fixed file is enough): {Reason}")]
    private static partial void LogPolicyUnreadable(ILogger logger, string policyPath, string reason);

    [LoggerMessage(EventId = 3002, Level = LogLevel.Warning, Message = "The broker isn't paired with a SHIP portal yet ({SettingsPath} is missing). Run 'ship-broker enroll <token>' with the command from the SHIP setup page.")]
    private static partial void LogNotEnrolled(ILogger logger, string settingsPath);

    [LoggerMessage(EventId = 3003, Level = LogLevel.Error, Message = "The broker certificate {Thumbprint} isn't in {IdentityPath} (missing, replaced or without its key). Pair the broker again from the SHIP setup page.")]
    private static partial void LogCertificateMissing(ILogger logger, string thumbprint, string identityPath);

    [LoggerMessage(EventId = 3004, Level = LogLevel.Warning, Message = "Couldn't reach the SHIP portal at {ChannelUrl}: {Reason}. Retrying in {Seconds} s.")]
    private static partial void LogConnectFailed(ILogger logger, Uri channelUrl, string reason, double seconds);

    [LoggerMessage(EventId = 3005, Level = LogLevel.Information, Message = "The SHIP portal closed the connection; reconnecting.")]
    private static partial void LogDisconnected(ILogger logger);

    [LoggerMessage(EventId = 3001, Level = LogLevel.Error, Message = "The pairing files in {Folder} can't be read ({Reason}). Pair the broker again from the SHIP setup page if this doesn't clear up.")]
    private static partial void LogSettingsUnreadable(ILogger logger, string folder, string reason);

    [LoggerMessage(EventId = 1107, Level = LogLevel.Warning, Message = "Sign in with Microsoft is turned on but stays off because the EntraSignIn settings in policy.json can't be used: {Problem}.")]
    private static partial void LogEntraSignInUnusable(ILogger logger, string problem);
}
