using System.Net.WebSockets;
using Ship.Channel;

namespace Ship.Broker.Linux.Pairing;

/// <summary><c>ship-broker enroll &lt;token&gt;</c>: pairs this broker with a portal using the command from its setup page.</summary>
internal static class EnrollCommand
{
    public static async Task<int> RunAsync(string tokenText, BrokerFolder folder, TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        EnrollmentToken token;
        try
        {
            token = EnrollmentToken.Decode(tokenText);
        }
        catch (FormatException ex)
        {
            error.WriteLine(ex.Message);
            return 1;
        }

        try
        {
            folder.Ensure();
        }
        catch (InvalidOperationException ex)
        {
            error.WriteLine(ex.Message);
            return 1;
        }

        using var certificate = new BrokerIdentity(folder).GetOrCreate();
        output.WriteLine($"Pairing with the SHIP portal at {token.ChannelUrl} ...");
        output.WriteLine($"Expecting portal certificate {CertificateFingerprint.Format(token.PortalFingerprint)}");
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(30));
            using var socket = await BrokerChannelClient.ConnectAsync(token.ChannelUrl, token.PortalFingerprint, certificate, token.Code, timeout.Token);
            using var connection = new ChannelConnection(socket);
            await connection.SendAsync(new ChannelMessage { Type = ChannelMessageType.Hello, Hello = BrokerInfo.CreateHello(directoryServer: null, dnsDomain: null) }, timeout.Token);
            await connection.CloseAsync(WebSocketCloseStatus.NormalClosure, "Enrolled", timeout.Token);
        }
        catch (Exception ex) when (ex is WebSocketException or OperationCanceledException or HttpRequestException)
        {
            error.WriteLine($"Pairing failed: {ex.Message}");
            error.WriteLine("Check that this machine can reach the address and the port isn't blocked. It's safe to run the same command again; if it keeps failing, create a new command (they expire after 30 minutes and work once).");
            return 2;
        }

        new BrokerSettings(token.ChannelUrl, token.PortalFingerprint, certificate.Thumbprint).Save(folder);
        output.WriteLine("Paired. A running broker connects within a few seconds.");
        return 0;
    }
}
