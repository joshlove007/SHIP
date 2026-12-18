using System.Net.WebSockets;
using System.Security.Principal;
using Ship.Channel;

namespace Ship.Broker;

/// <summary><c>ship-broker enroll &lt;token&gt;</c>: pairs this broker with a portal using the command from its setup page.</summary>
internal static class EnrollCommand
{
    public static async Task<int> RunAsync(string tokenText)
    {
        using (var identity = WindowsIdentity.GetCurrent())
        {
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            {
                await Console.Error.WriteLineAsync("Run this from an elevated (Run as administrator) PowerShell window.");
                return 1;
            }
        }

        EnrollmentToken token;
        try
        {
            token = EnrollmentToken.Decode(tokenText);
        }
        catch (FormatException ex)
        {
            await Console.Error.WriteLineAsync(ex.Message);
            return 1;
        }

        EventLogSource.EnsureRegistered();
        if (BrokerDataDirectory.Ensure())
        {
            Console.WriteLine($"{BrokerDataDirectory.Path} could be changed by other users, so its old contents were discarded.");
        }

        using (var certificate = BrokerIdentity.GetOrCreate(BrokerIdentity.DefaultIdentityPath))
        {
            Console.WriteLine($"Pairing with the SHIP portal at {token.ChannelUrl} ...");
            Console.WriteLine($"Expecting portal certificate {CertificateFingerprint.Format(token.PortalFingerprint)}");
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                using var socket = await BrokerChannelClient.ConnectAsync(token.ChannelUrl, token.PortalFingerprint, certificate, token.Code, timeout.Token);
                using var connection = new ChannelConnection(socket);
                await connection.SendAsync(new ChannelMessage { Type = ChannelMessageType.Hello, Hello = BrokerInfo.CreateHello() }, timeout.Token);
                await connection.CloseAsync(WebSocketCloseStatus.NormalClosure, "Enrolled", timeout.Token);
            }
            catch (Exception ex) when (ex is WebSocketException or OperationCanceledException or HttpRequestException)
            {
                await Console.Error.WriteLineAsync($"Pairing failed: {ex.Message}");
                await Console.Error.WriteLineAsync("Check that this server can reach the address and the port isn't blocked. It's safe to run the same command again; if it keeps failing, create a new command (they expire after 30 minutes and work once).");
                return 2;
            }

            new BrokerSettings(token.ChannelUrl, token.PortalFingerprint, certificate.Thumbprint).Save(BrokerSettings.DefaultPath);
        }

        Console.WriteLine("Paired. The SHIP Broker service connects within a few seconds (start it with: Start-Service 'SHIP Broker').");
        return 0;
    }
}
