using System.Net.WebSockets;
using Microsoft.Extensions.Options;
using Ship.Broker.Core;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Entra;
using Ship.Broker.Core.Sessions;
using Ship.Broker.Core.Updates;
using Ship.Channel;

namespace Ship.Broker;

/// <summary>What happened to the settings folder and policy before the host started, for the service to report.</summary>
internal sealed record BrokerStartup(bool DiscardedUntrustedSettings, string? PolicyError);

/// <summary>Keeps the outbound connection to the SHIP portal open, reconnecting with backoff, and serves its requests.</summary>
internal sealed partial class BrokerService(
    BrokerChannelClient client,
    BrokerStartup startup,
    IOptionsMonitor<EntraSignInPolicy> entraSignIn,
    AuthenticatorKeyCheck authenticatorKey,
    ITicketKey ticketKey,
    BrokerUpdates updates,
    ConnectedFile connectedFile,
    TimeProvider timeProvider,
    ILogger<BrokerService> logger) : BackgroundService
{
    private static readonly TimeSpan NotEnrolledPollInterval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan MaxBackoff = TimeSpan.FromMinutes(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (startup.DiscardedUntrustedSettings)
        {
            LogDiscardedUntrustedSettings(logger, BrokerDataDirectory.Path);
        }

        if (startup.PolicyError is { } policyError)
        {
            LogPolicyUnreadable(logger, Path.Combine(BrokerDataDirectory.Path, "policy.json"), policyError);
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

        while (!stoppingToken.IsCancellationRequested)
        {
            // Read on every attempt so a new enrollment is picked up without restarting the service.
            var settings = BrokerSettings.Load(BrokerSettings.DefaultPath);
            if (settings is null)
            {
                if (!warnedNotEnrolled)
                {
                    LogNotEnrolled(logger, BrokerSettings.DefaultPath);
                    warnedNotEnrolled = true;
                }

                await Task.Delay(NotEnrolledPollInterval, stoppingToken);
                continue;
            }

            warnedNotEnrolled = false;
            using var certificate = BrokerIdentity.Find(settings.CertificateThumbprint);
            if (certificate is null)
            {
                LogCertificateMissing(logger, settings.CertificateThumbprint);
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
                    var hello = BrokerInfo.CreateHello() with { CanSelfUpdate = updates.CanSelfUpdate };
                    await client.RunSessionAsync(socket, hello, stoppingToken, () =>
                    {
                        connectedFile.Write(hello.BrokerVersion, timeProvider.GetUtcNow());
                        BrokerDataDirectory.Protect(WindowsUpdateFolders.ConnectedFile);
                    });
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
    }

    [LoggerMessage(EventId = 3001, Level = LogLevel.Error, Message = "{Directory} could be changed by users other than SYSTEM and Administrators, so its contents were discarded. Pair the broker again from the SHIP setup page.")]
    private static partial void LogDiscardedUntrustedSettings(ILogger logger, string directory);

    [LoggerMessage(EventId = 3006, Level = LogLevel.Error, Message = "{PolicyPath} can't be read, so every feature that reads the policy refuses until it's fixed (saving the fixed file is enough): {Reason}")]
    private static partial void LogPolicyUnreadable(ILogger logger, string policyPath, string reason);

    [LoggerMessage(EventId = 3002, Level = LogLevel.Warning, Message = "The broker isn't paired with a SHIP portal yet ({SettingsPath} is missing). Run 'ship-broker enroll <token>' from the SHIP setup page.")]
    private static partial void LogNotEnrolled(ILogger logger, string settingsPath);

    [LoggerMessage(EventId = 3003, Level = LogLevel.Error, Message = "The broker certificate {Thumbprint} is missing from LocalMachine\\My. Pair the broker again from the SHIP setup page.")]
    private static partial void LogCertificateMissing(ILogger logger, string thumbprint);

    [LoggerMessage(EventId = 3004, Level = LogLevel.Warning, Message = "Couldn't reach the SHIP portal at {ChannelUrl}: {Reason}. Retrying in {Seconds} s.")]
    private static partial void LogConnectFailed(ILogger logger, Uri channelUrl, string reason, double seconds);

    [LoggerMessage(EventId = 3005, Level = LogLevel.Information, Message = "The SHIP portal closed the connection; reconnecting.")]
    private static partial void LogDisconnected(ILogger logger);

    [LoggerMessage(EventId = 1107, Level = LogLevel.Warning, Message = "Sign in with Microsoft is turned on but stays off because the EntraSignIn settings in policy.json can't be used: {Problem}.")]
    private static partial void LogEntraSignInUnusable(ILogger logger, string problem);

}
