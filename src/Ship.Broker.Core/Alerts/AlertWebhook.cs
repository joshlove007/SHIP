using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Ship.Broker.Core.PushChannels;

namespace Ship.Broker.Core.Alerts;

/// <summary>
/// An alert as a signed JSON POST: <c>X-Ship-Signature: sha256=&lt;hex HMAC-SHA256 of "timestamp.body"&gt;</c>, with the Unix
/// time in <c>X-Ship-Timestamp</c>. Sent through <see cref="PushHttp"/>, so it can't be pointed at loopback or link-local.
/// </summary>
public static class AlertWebhook
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    public static string Sign(string secret, long timestamp, string body) =>
        "sha256=" + Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes($"{timestamp}.{body}")));

    /// <returns>Null when it was taken, else why not (safe to log).</returns>
    public static async Task<string?> SendAsync(
        PushHttp http, string url, string secret, bool allowPrivateNetwork, string kind, string title, string message, DateTimeOffset at,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(http);
        if (PushServerAddress.Parse(url) is not { } address)
        {
            return "the webhook address isn't valid";
        }

        var body = JsonSerializer.Serialize(new { id = Guid.NewGuid(), source = "SHIP", kind, title, message, at }, JsonSerializerOptions.Web);
        var timestamp = at.ToUnixTimeSeconds();
        using var request = new HttpRequestMessage(HttpMethod.Post, address) { Content = new StringContent(body, Encoding.UTF8, new MediaTypeHeaderValue("application/json")) };
        request.Headers.TryAddWithoutValidation("X-Ship-Timestamp", timestamp.ToString(System.Globalization.CultureInfo.InvariantCulture));
        request.Headers.TryAddWithoutValidation("X-Ship-Signature", Sign(secret, timestamp, body));
        request.Options.Set(PushHttp.AllowPrivateNetwork, allowPrivateNetwork);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(Timeout);
        try
        {
            using var response = await http.SendAsync(request, limit.Token);
            return response.IsSuccessStatusCode ? null : $"the server answered {(int)response.StatusCode}";
        }
#pragma warning disable CA1031 // Whatever went wrong, the caller only logs it.
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
#pragma warning restore CA1031
        {
            return ex.GetType().Name + ": " + ex.Message;
        }
    }
}
