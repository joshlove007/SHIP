using System.Globalization;
using System.Text.RegularExpressions;

namespace Ship.Broker.Core.PushChannels;

/// <summary>
/// A user's confirmed place to get codes and notices: the channel and the destination on it (an ntfy topic, a Gotify app
/// token, a Pushover user key, a Telegram chat id or a Signal number). Some of these work like passwords (anyone who knows
/// an ntfy.sh topic can read it), so this type never prints the destination.
/// </summary>
/// <param name="Endpoint">
/// The server it was confirmed on (<see cref="PushSecrets.Endpoint"/>). Only used while the channel still points there: a
/// Gotify token or an ntfy topic is never sent to a server the user didn't confirm it on.
/// </param>
public sealed record PushDestination(PushChannelKind Kind, string Address, DateTimeOffset ConfirmedAt, string? Endpoint = null)
{
    public override string ToString() => $"{nameof(PushDestination)} {{ Kind = {Kind} }}";
}

/// <summary>What a destination may look like on each channel, and how much of it may be shown.</summary>
public static partial class PushDestinationRules
{
    /// <summary>The fewest characters an ntfy topic needs: on a public server, the topic is all that keeps others from reading it.</summary>
    public const int MinimumTopicLength = 12;

    /// <summary>The channel named <paramref name="kind"/> (as the policy writes it), or null.</summary>
    public static PushChannelKind? Kind(string? kind) =>
        Enum.TryParse<PushChannelKind>(kind, ignoreCase: true, out var parsed) && Enum.IsDefined(parsed) && !int.TryParse(kind, out _) ? parsed : null;

    /// <summary>The destination as SHIP keeps and uses it, or null when it isn't one <paramref name="kind"/> takes.</summary>
    public static string? Normalize(PushChannelKind kind, string? address)
    {
        if (address is null || address.Length > 200)
        {
            return null;
        }

        var text = address.Trim();
        return kind switch
        {
            PushChannelKind.Ntfy when NtfyTopic().IsMatch(text) => text,
            PushChannelKind.Gotify when GotifyToken().IsMatch(text) => text,
            PushChannelKind.Pushover when PushoverKey().IsMatch(text) => text,
            // One chat id, one destination: 0123 and 123 are the same chat to Telegram, so they share codes and limits here.
            PushChannelKind.Telegram when TelegramChat().IsMatch(text) && long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var chat) =>
                chat.ToString(CultureInfo.InvariantCulture),
            PushChannelKind.Signal when PhoneNumber().IsMatch(PhoneDigits(text)) => PhoneDigits(text),
            _ => null,
        };
    }

    /// <summary>What to tell someone whose destination doesn't fit.</summary>
    public static string Problem(PushChannelKind kind) => kind switch
    {
        PushChannelKind.Ntfy => $"Enter a topic of {MinimumTopicLength} to 64 letters, digits, - or _. Make it hard to guess: anyone who knows it can read it.",
        PushChannelKind.Gotify => "Enter the token of the application you created in Gotify.",
        PushChannelKind.Pushover => "Enter your Pushover user key: 30 letters and digits.",
        PushChannelKind.Telegram => "Enter the chat id: a number, for example 123456789.",
        _ => "Enter your number with the country code, for example +15551234567.",
    };

    /// <summary>Enough of the destination to recognize it, never all of one that works like a password.</summary>
    public static string Shown(PushChannelKind kind, string address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return kind switch
        {
            PushChannelKind.Ntfy => address.Length > 4 ? address[..3] + "…" : "…",
            PushChannelKind.Gotify => "application token",
            PushChannelKind.Pushover => "…" + address[^4..],
            PushChannelKind.Telegram => "…" + (address.Length > 3 ? address[^3..] : address),
            _ => "…" + address[^4..],
        };
    }

    // Spaces, dashes, dots and brackets people write in phone numbers.
    private static string PhoneDigits(string text) => string.Concat(text.Where(c => c is not (' ' or '-' or '.' or '(' or ')')));

    [GeneratedRegex(@"\A[A-Za-z0-9_-]{12,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex NtfyTopic();

    [GeneratedRegex(@"\A[A-Za-z0-9._-]{10,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex GotifyToken();

    [GeneratedRegex(@"\A[A-Za-z0-9]{30}\z", RegexOptions.CultureInvariant)]
    private static partial Regex PushoverKey();

    [GeneratedRegex(@"\A-?[0-9]{1,18}\z", RegexOptions.CultureInvariant)]
    private static partial Regex TelegramChat();

    [GeneratedRegex(@"\A\+[1-9][0-9]{6,14}\z", RegexOptions.CultureInvariant)]
    private static partial Regex PhoneNumber();
}
