using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json.Serialization;

namespace Ship.Broker.Core.PushChannels;

/// <summary>A push message: a short title and text, which may hold a one-time code, so this type never prints the text.</summary>
/// <param name="Urgent">A code someone is waiting for: delivered with a higher priority where the channel has one.</param>
public sealed record PushMessage(string Title, string Text, bool Urgent = false)
{
    public override string ToString() => $"{nameof(PushMessage)} {{ Title = {Title} }}";
}

/// <summary>Builds the HTTP request each channel's API expects. Nothing here sends anything.</summary>
public static class PushRequests
{
    public const int MaxTextLength = 1000;

    /// <summary>The request that sends <paramref name="message"/> to <paramref name="destination"/>.</summary>
    /// <param name="token">The channel's token for its server, or null when it has none (only ntfy may go without).</param>
    /// <exception cref="PushSendException">The channel isn't set up well enough to send (no server, no token).</exception>
    public static HttpRequestMessage Build(PushChannelsPolicy policy, PushDestination destination, PushMessage message, string? token)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentNullException.ThrowIfNull(message);
        var title = OneLine(message.Title, 100);
        var text = message.Text.Length > MaxTextLength ? message.Text[..MaxTextLength] : message.Text;
        var address = PushDestinationRules.Normalize(destination.Kind, destination.Address) ?? throw new PushSendException("the destination isn't valid") { Permanent = true };
        HttpRequestMessage request;
        switch (destination.Kind)
        {
            case PushChannelKind.Ntfy:
                request = new HttpRequestMessage(HttpMethod.Post, Server(policy, destination.Kind) + "/" + address)
                {
                    Content = new StringContent(text, Encoding.UTF8, "text/plain"),
                };
                // Headers are ASCII; ntfy reads RFC 2047 for anything else.
                request.Headers.TryAddWithoutValidation("Title", HeaderText(title));
                request.Headers.TryAddWithoutValidation("Priority", message.Urgent ? "high" : "default");
                request.Headers.TryAddWithoutValidation("Tags", "lock");
                if (token is not null)
                {
                    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                }

                break;
            case PushChannelKind.Gotify:
                request = new HttpRequestMessage(HttpMethod.Post, Server(policy, destination.Kind) + "/message")
                {
                    Content = JsonContent.Create(new GotifyMessage(title, text, message.Urgent ? 8 : 5)),
                };
                request.Headers.TryAddWithoutValidation("X-Gotify-Key", address);
                break;
            case PushChannelKind.Pushover:
                request = new HttpRequestMessage(HttpMethod.Post, PushSecrets.PushoverApi + "/1/messages.json")
                {
                    Content = new FormUrlEncodedContent(
                    [
                        new("token", Required(token, destination.Kind)),
                        new("user", address),
                        new("title", title),
                        new("message", text),
                        new("priority", message.Urgent ? "1" : "0"),
                    ]),
                };
                break;
            case PushChannelKind.Telegram:
                var bot = Required(token, destination.Kind);
                if (!PushSecrets.TelegramToken().IsMatch(bot))
                {
                    throw new PushSendException("the Telegram bot token isn't valid") { Permanent = true };
                }

                request = new HttpRequestMessage(HttpMethod.Post, $"{PushSecrets.TelegramApi}/bot{bot}/sendMessage")
                {
                    Content = JsonContent.Create(new TelegramMessage(long.Parse(address, System.Globalization.CultureInfo.InvariantCulture), title + "\n" + text, true)),
                };
                break;
            case PushChannelKind.Signal:
                var sender = policy.SignalNumber?.Trim() is { Length: > 0 } number && PushDestinationRules.Normalize(PushChannelKind.Signal, number) is { } valid
                    ? valid
                    : throw new PushSendException("the Signal sender number isn't set") { Permanent = true };
                request = new HttpRequestMessage(HttpMethod.Post, Server(policy, destination.Kind) + "/v2/send")
                {
                    Content = JsonContent.Create(new SignalMessage(title + "\n" + text, sender, [address])),
                };
                break;
            default:
                throw new PushSendException("unknown channel") { Permanent = true };
        }

        return request;
    }

    private static string Server(PushChannelsPolicy policy, PushChannelKind kind) =>
        policy.Server(kind) ?? throw new PushSendException($"the {kind} server isn't set") { Permanent = true };

    private static string Required(string? token, PushChannelKind kind) =>
        token ?? throw new PushSendException($"the {kind} token isn't set") { Permanent = true };

    private static string OneLine(string text, int max)
    {
        var line = string.Concat(text.Where(c => !char.IsControl(c))).Trim();
        return line.Length > max ? line[..max] : line;
    }

    private static string HeaderText(string text) => text.All(char.IsAscii) ? text : string.Concat(text.Where(char.IsAscii));

    private sealed record GotifyMessage(
        [property: JsonPropertyName("title")] string Title,
        [property: JsonPropertyName("message")] string Message,
        [property: JsonPropertyName("priority")] int Priority);

    private sealed record TelegramMessage(
        [property: JsonPropertyName("chat_id")] long ChatId,
        [property: JsonPropertyName("text")] string Text,
        [property: JsonPropertyName("disable_web_page_preview")] bool DisablePreview);

    private sealed record SignalMessage(
        [property: JsonPropertyName("message")] string Message,
        [property: JsonPropertyName("number")] string Number,
        [property: JsonPropertyName("recipients")] IReadOnlyList<string> Recipients);
}
