using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.PushChannels;

/// <summary>Where the host keeps one channel's token (ntfy, Pushover or Telegram), in the same format as the SMTP password.</summary>
public sealed record PushSecretStore(PushChannelKind Kind, IMailPasswordStore Store);

/// <summary>
/// The channels' tokens. Like the SMTP password (<see cref="MailCredentials"/>), each is tied to the server it was entered
/// for, so an admin who can change the settings can't point them at a server of their own and have the broker send the
/// token there; changing the server means entering the token again. Tokens never leave the broker except to their server.
/// </summary>
public sealed partial class PushSecrets(IEnumerable<PushSecretStore> stores, ILogger<PushSecrets> logger)
{
    /// <summary>The channels with a token, and the setting each one is.</summary>
    public static readonly IReadOnlyDictionary<PushChannelKind, string> Settings = new Dictionary<PushChannelKind, string>
    {
        [PushChannelKind.Ntfy] = nameof(PushChannelsPolicy.NtfyToken),
        [PushChannelKind.Pushover] = nameof(PushChannelsPolicy.PushoverToken),
        [PushChannelKind.Telegram] = nameof(PushChannelsPolicy.TelegramToken),
    };

    /// <summary>The fixed servers of the channels that have one.</summary>
    public const string PushoverApi = "https://api.pushover.net";

    public const string TelegramApi = "https://api.telegram.org";

    private readonly IReadOnlyList<PushSecretStore> _stores = [.. stores];

    /// <summary>Whether the host has somewhere to keep <paramref name="kind"/>'s token.</summary>
    public bool CanStore(PushChannelKind kind) => StoreFor(kind) is not null;

    public bool IsSet(PushChannelKind kind) => StoreFor(kind)?.Exists == true;

    /// <summary>A fingerprint of where the token goes: the channel and its server.</summary>
    public static string Endpoint(PushChannelKind kind, PushChannelsPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var server = kind switch
        {
            PushChannelKind.Pushover => PushoverApi,
            PushChannelKind.Telegram => TelegramApi,
            _ => policy.Server(kind) ?? string.Empty,
        };
        // The scheme and host are already lower case (Uri); a path keeps its case, since servers may tell paths apart by it.
        var text = string.Join('|', "v1", kind, server);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    }

    /// <summary>
    /// The token for <paramref name="kind"/>, if one was saved for the server <paramref name="policy"/> names; null when none
    /// is saved. Throws (and logs) when the saved one is for another server.
    /// </summary>
    /// <exception cref="PushSendException">The token was saved for a different server, or its file can't be read.</exception>
    public string? TokenFor(PushChannelKind kind, PushChannelsPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        MailPasswordSnapshot? stored;
        try
        {
            stored = StoreFor(kind)?.Load();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // A damaged or unreadable file (I/O, permissions, DPAPI): reported like any send that didn't go out. Only the
            // exception's type is kept, so nothing from the file can end up in a log.
            LogUnreadable(logger, kind, ex.GetType().Name);
            throw new PushSendException($"the {kind} token couldn't be read; enter it again in Settings (Push channels)");
        }

        if (stored is null)
        {
            return null;
        }

        if (string.Equals(stored.Endpoint, Endpoint(kind, policy), StringComparison.Ordinal))
        {
            return stored.Password;
        }

        LogHeldBack(logger, kind);
        throw new PushSendException($"the {kind} token was saved for a different server; enter it again in Settings (Push channels)");
    }

    internal IMailPasswordStore? StoreFor(PushChannelKind kind) => _stores.LastOrDefault(store => store.Kind == kind)?.Store;

    /// <summary>Why <paramref name="value"/> can't be <paramref name="kind"/>'s token, or null.</summary>
    internal static string? Problem(PushChannelKind kind, string value) => kind switch
    {
        PushChannelKind.Ntfy when !NtfyToken().IsMatch(value) => "That doesn't look like an ntfy access token (tk_ followed by letters and digits).",
        PushChannelKind.Pushover when !PushoverToken().IsMatch(value) => "That doesn't look like a Pushover application token (30 letters and digits).",
        PushChannelKind.Telegram when !TelegramToken().IsMatch(value) => "That doesn't look like a bot token from BotFather (digits, a colon, then letters and digits).",
        _ => null,
    };

    [GeneratedRegex(@"\A[A-Za-z0-9_-]{1,128}\z", RegexOptions.CultureInvariant)]
    private static partial Regex NtfyToken();

    [GeneratedRegex(@"\A[A-Za-z0-9]{30}\z", RegexOptions.CultureInvariant)]
    private static partial Regex PushoverToken();

    [GeneratedRegex(@"\A[0-9]{1,20}:[A-Za-z0-9_-]{20,100}\z", RegexOptions.CultureInvariant)]
    internal static partial Regex TelegramToken();

    [LoggerMessage(EventId = 6422, Level = LogLevel.Warning, Message = "The {Kind} token wasn't sent: it was saved for a different server. Enter it again in Settings (Push channels).")]
    private static partial void LogHeldBack(ILogger logger, PushChannelKind kind);

    [LoggerMessage(EventId = 6424, Level = LogLevel.Error, Message = "The {Kind} token can't be read ({Reason}), so nothing was sent through it. Enter it again in Settings (Push channels).")]
    private static partial void LogUnreadable(ILogger logger, PushChannelKind kind, string reason);
}

/// <summary>One channel's write-only token in Settings, tied to the server it's for.</summary>
public sealed class PushSecretSetting(PushChannelKind kind, IMailPasswordStore store) : ISettingSecret
{
    public string Section => PushChannelsPolicy.SectionName;

    public string Setting => PushSecrets.Settings[kind];

    public bool IsSet => store.Exists;

    public void Save(string value, object policy) => store.Save(value, PushSecrets.Endpoint(kind, (PushChannelsPolicy)policy));

    public void Clear() => store.Delete();

    public string? Problem(string value) => PushSecrets.Problem(kind, value);
}

/// <summary>
/// Refuses a Push channels change that would send a stored token somewhere else (a new ntfy server needs the token entered
/// again or cleared in the same save), or that turns on Pushover or Telegram without their token.
/// </summary>
public sealed class PushEndpointCheck(PushSecrets secrets) : ISettingsCheck
{
    public Task<IReadOnlyList<SettingFieldError>> CheckAsync(SettingsChange change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);
        var errors = new List<SettingFieldError>();
        if (change.Policy is PushChannelsPolicy now)
        {
            foreach (var (kind, setting) in PushSecrets.Settings)
            {
                var changed = change.ChangedSecrets.Contains(setting, StringComparer.OrdinalIgnoreCase);
                var cleared = change.ClearedSecrets.Contains(setting, StringComparer.OrdinalIgnoreCase);
                if (!changed && secrets.IsSet(kind) && change.Previous is PushChannelsPolicy before &&
                    PushSecrets.Endpoint(kind, now) != PushSecrets.Endpoint(kind, before))
                {
                    errors.Add(new SettingFieldError(setting, "You changed the server. Enter the token again for the new server (or clear it) to save."));
                }

                // Pushover and Telegram can't send without their token: on needs one saved before, or a new one in this save.
                if (kind != PushChannelKind.Ntfy && now.IsOn(kind) && (cleared || (!changed && !secrets.IsSet(kind))))
                {
                    errors.Add(new SettingFieldError(setting, cleared ? $"Turn {kind} off to clear its token, or enter a new one." : $"Enter the token to turn {kind} on."));
                }
            }
        }

        return Task.FromResult<IReadOnlyList<SettingFieldError>>(errors);
    }
}

/// <summary>
/// A push message that didn't go out. The message is safe to log: it never holds a token, a destination or the text sent.
/// </summary>
public sealed class PushSendException : Exception
{
    public PushSendException()
    {
    }

    public PushSendException(string message)
        : base(message)
    {
    }

    public PushSendException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    /// <summary>The service answered and refused (a 4xx status): trying again won't help.</summary>
    public bool Permanent { get; init; }
}
