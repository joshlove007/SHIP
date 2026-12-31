using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

using Ship.Broker.Core.Sessions;

namespace Ship.Broker.Core.PushChannels;

/// <summary>
/// The <c>PushChannels</c> section of the broker policy (<c>policy.json</c> on the DC): services besides email that users can
/// get recovery codes and security notices through. Users add their own destination in My profile and confirm it with a code
/// sent there; recovery profiles decide who may reset a password with it (<c>PushCode</c>). Tokens aren't in policy.json:
/// the broker keeps them encrypted like the SMTP password, tied to the server they're for.
/// </summary>
/// <example>
/// <code>
/// "PushChannels": {
///   "NtfyEnabled": true,
///   "NtfyServer": "https://ntfy.sh",
///   "PushoverEnabled": true,
///   "SecurityNotices": true
/// }
/// </code>
/// </example>
[SettingsSection("Push channels", Description = "ntfy, Gotify, Pushover, Telegram and Signal: other places users can get recovery codes and security notices.", Order = 91)]
public sealed class PushChannelsPolicy : IValidatableObject, IEveryTimeAge
{
    public const string SectionName = "PushChannels";

    public const string DefaultNtfyServer = "https://ntfy.sh";

    /// <summary>Also sends security notices (and the notice after a password reset) to the user's push channel. Default: on.</summary>
    [Display(Name = "Send security notices there too", Description = "Notices about changes to an account also go to the owner's confirmed push channel, besides email.", GroupName = "General", Order = 1)]
    public bool SecurityNotices { get; set; } = true;

    /// <summary>
    /// Lets the ntfy, Gotify and Signal servers be on a private network (10.x, 172.16-31.x, 192.168.x, fc00::/7), and only
    /// there over plain http. Loopback and link-local addresses are never allowed. Default: off.
    /// </summary>
    [Display(Name = "Allow servers on a private network", Description = "For a self-hosted ntfy, Gotify or Signal server inside your network (plain http is allowed only there). Loopback and link-local addresses are never used.", GroupName = "General", Order = 2)]
    public bool AllowPrivateNetwork { get; set; }

    /// <summary>Adding or changing a destination needs a sign-in at most this old. Default: 15 minutes.</summary>
    [Display(Name = "Recent sign-in needed for changes", Description = "Adding or changing a destination needs a confirm at most this old. Only matters while its group is set to Every time, and only below 5 minutes: a confirm then counts for one action, or for 5 minutes if unused, whichever is shorter.", GroupName = "General", Order = 3)]
    [Range(typeof(TimeSpan), "00:01:00", "1.00:00:00")]
    public TimeSpan SaveMaxSignInAge { get; set; } = TimeSpan.FromMinutes(15);

    TimeSpan IEveryTimeAge.EveryTimeAge { get => SaveMaxSignInAge; set => SaveMaxSignInAge = value; }

    /// <summary>Where confirmed destinations are kept. Default: <see cref="PushDestinationStorage.BrokerFiles"/>.</summary>
    [Display(Name = "Where destinations are stored", Description = "Encrypted files SHIP keeps, or an attribute on the user (encrypted and tied to the account either way).", GroupName = "Storage", Order = 5)]
    public PushDestinationStorage Storage { get; set; } = PushDestinationStorage.BrokerFiles;

    /// <summary>The attribute for <see cref="PushDestinationStorage.DirectoryAttribute"/>: a single-valued string the broker may write. Default: none.</summary>
    [Display(Name = "Attribute", Description = "A string attribute on the user, for example an unused extensionAttribute. The value is encrypted, so others can't read or copy it.", GroupName = "Storage", Order = 6)]
    [SettingEditor(SettingEditor.LdapAttribute)]
    [MaxLength(64)]
    [RegularExpression("^[A-Za-z][A-Za-z0-9-]{0,63}$", ErrorMessage = "Enter an attribute name, for example extensionAttribute10.")]
    public string? Attribute { get; set; }

    /// <summary>Turns on ntfy. Default: off.</summary>
    [Display(Name = "Use ntfy", Description = "Users subscribe to a topic of their own in the ntfy app.", GroupName = "ntfy", Order = 10)]
    public bool NtfyEnabled { get; set; }

    /// <summary>The ntfy server. Default: https://ntfy.sh.</summary>
    [Display(Name = "Server", Description = "https://ntfy.sh, or your own ntfy server.", GroupName = "ntfy", Order = 11)]
    [MaxLength(PushServerAddress.MaxLength)]
    public string? NtfyServer { get; set; } = DefaultNtfyServer;

    /// <summary>An access token for a server that needs one to publish, write-only. Changing the server means entering it again.</summary>
    [Display(Name = "Access token", Description = "Only for a server that needs one to publish. Stored encrypted on the domain controller and tied to the server above.", GroupName = "ntfy", Order = 12)]
    [SettingEditor(SettingEditor.Secret)]
    public string? NtfyToken { get; }

    /// <summary>Turns on Gotify. Default: off.</summary>
    [Display(Name = "Use Gotify", Description = "Users create an application on your Gotify server and enter its token.", GroupName = "Gotify", Order = 20)]
    public bool GotifyEnabled { get; set; }

    /// <summary>The Gotify server. Default: none.</summary>
    [Display(Name = "Server", Description = "Your Gotify server, for example https://gotify.example.com.", GroupName = "Gotify", Order = 21)]
    [MaxLength(PushServerAddress.MaxLength)]
    public string? GotifyServer { get; set; }

    /// <summary>Turns on Pushover. Default: off.</summary>
    [Display(Name = "Use Pushover", Description = "Users enter their Pushover user key.", GroupName = "Pushover", Order = 30)]
    public bool PushoverEnabled { get; set; }

    /// <summary>The Pushover application's API token, write-only.</summary>
    [Display(Name = "Application token", Description = "From the application you created at pushover.net. Stored encrypted on the domain controller.", GroupName = "Pushover", Order = 31)]
    [SettingEditor(SettingEditor.Secret)]
    public string? PushoverToken { get; }

    /// <summary>Turns on Telegram. Default: off.</summary>
    [Display(Name = "Use Telegram", Description = "Users start a chat with your bot and enter the chat id.", GroupName = "Telegram", Order = 40)]
    public bool TelegramEnabled { get; set; }

    /// <summary>The bot's name, so users can find it (without the @). Default: none.</summary>
    [Display(Name = "Bot name", Description = "Shown to users so they can find the bot, for example ShipCodesBot.", GroupName = "Telegram", Order = 41)]
    [MaxLength(64)]
    [RegularExpression("^@?[A-Za-z][A-Za-z0-9_]{3,63}$", ErrorMessage = "Enter the bot's username, for example ShipCodesBot.")]
    public string? TelegramBotName { get; set; }

    /// <summary>The bot token from BotFather, write-only.</summary>
    [Display(Name = "Bot token", Description = "From BotFather. Stored encrypted on the domain controller.", GroupName = "Telegram", Order = 42)]
    [SettingEditor(SettingEditor.Secret)]
    public string? TelegramToken { get; }

    /// <summary>Turns on Signal through signal-cli-rest-api. Default: off.</summary>
    [Display(Name = "Use Signal", Description = "Through a signal-cli-rest-api server. Users enter their phone number.", GroupName = "Signal", Order = 50)]
    public bool SignalEnabled { get; set; }

    /// <summary>The signal-cli-rest-api server. Default: none.</summary>
    [Display(Name = "Server", Description = "Your signal-cli-rest-api server, for example http://10.0.0.5:8080 (with private networks allowed).", GroupName = "Signal", Order = 51)]
    [MaxLength(PushServerAddress.MaxLength)]
    public string? SignalServer { get; set; }

    /// <summary>The number registered with that server, messages come from. Default: none.</summary>
    [Display(Name = "Sender number", Description = "The number registered on that server, with the country code, for example +15551234567.", GroupName = "Signal", Order = 52)]
    [MaxLength(16)]
    [RegularExpression(@"^\+[1-9][0-9]{6,14}$", ErrorMessage = "Enter the number with the country code, for example +15551234567.")]
    public string? SignalNumber { get; set; }

    /// <summary>Whether <paramref name="kind"/> is turned on (its other settings are checked when it's saved).</summary>
    public bool IsOn(PushChannelKind kind) => kind switch
    {
        PushChannelKind.Ntfy => NtfyEnabled,
        PushChannelKind.Gotify => GotifyEnabled,
        PushChannelKind.Pushover => PushoverEnabled,
        PushChannelKind.Telegram => TelegramEnabled,
        PushChannelKind.Signal => SignalEnabled,
        _ => false,
    };

    /// <summary>The channels that are on, in a fixed order.</summary>
    public IEnumerable<PushChannelKind> Enabled => Enum.GetValues<PushChannelKind>().Where(IsOn);

    /// <summary>The server for <paramref name="kind"/>, normalized, or null for a channel with a fixed one (or none set).</summary>
    public string? Server(PushChannelKind kind) => (kind switch
    {
        PushChannelKind.Ntfy => NtfyServer,
        PushChannelKind.Gotify => GotifyServer,
        PushChannelKind.Signal => SignalServer,
        _ => null,
    }) is { } text && PushServerAddress.Parse(text) is { } uri ? PushServerAddress.Normalize(uri) : null;

    /// <summary>The attribute name, when it's one SHIP may send to the directory.</summary>
    public string? ValidAttribute =>
        Attribute?.Trim() is { Length: > 0 and <= 64 } name && char.IsAsciiLetter(name[0]) && name.All(c => char.IsAsciiLetterOrDigit(c) || c == '-') ? name : null;

    // Attributes other features own: sharing one would overwrite what they keep there.
    private static readonly string[] OwnedElsewhere = ["pwmOtpSecret", "pwmResponseSet", "otherMailbox", "mail", "mobile", "telephoneNumber", "userPrincipalName", "sAMAccountName"];

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        foreach (var (enabled, server, field, name) in new[]
        {
            (NtfyEnabled, NtfyServer, nameof(NtfyServer), "ntfy"),
            (GotifyEnabled, GotifyServer, nameof(GotifyServer), "Gotify"),
            (SignalEnabled, SignalServer, nameof(SignalServer), "Signal"),
        })
        {
            if (!string.IsNullOrWhiteSpace(server) && PushServerAddress.Problem(server, AllowPrivateNetwork) is { } problem)
            {
                yield return new ValidationResult(problem, [field]);
            }
            else if (enabled && string.IsNullOrWhiteSpace(server))
            {
                yield return new ValidationResult($"Enter the {name} server to turn it on.", [field]);
            }
        }

        if (SignalEnabled && string.IsNullOrWhiteSpace(SignalNumber))
        {
            yield return new ValidationResult("Enter the number messages come from to turn Signal on.", [nameof(SignalNumber)]);
        }

        if (Storage == PushDestinationStorage.DirectoryAttribute && string.IsNullOrWhiteSpace(Attribute))
        {
            yield return new ValidationResult("Name the attribute destinations are stored in.", [nameof(Attribute)]);
        }

        if (Attribute?.Trim() is { Length: > 0 } attribute &&
            (Admin.AdminPolicy.IsReservedFromSecrets(attribute) || OwnedElsewhere.Contains(attribute, StringComparer.OrdinalIgnoreCase)))
        {
            yield return new ValidationResult(
                $"{attribute} can't hold push destinations: SHIP reads it to decide what's allowed, or it holds something else (a password, a key, an authenticator, answers or contact details).",
                [nameof(Attribute)]);
        }
    }
}
