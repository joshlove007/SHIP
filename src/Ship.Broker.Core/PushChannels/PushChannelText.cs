using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.PushChannels;

/// <summary>What users see about each channel, and the status My profile shows.</summary>
public static class PushChannelText
{
    public static string Name(PushChannelKind kind) => kind switch
    {
        PushChannelKind.Ntfy => "ntfy",
        _ => kind.ToString(),
    };

    public static PushChannelOption Option(PushChannelKind kind, PushChannelsPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return kind switch
        {
            PushChannelKind.Ntfy => new(kind.ToString(), Name(kind), "Topic",
                $"Make up a topic only you know ({PushDestinationRules.MinimumTopicLength} or more letters and digits) and subscribe to it in the ntfy app" +
                (policy.Server(kind) is { } server && !string.Equals(server, PushChannelsPolicy.DefaultNtfyServer, StringComparison.OrdinalIgnoreCase) ? $" on {server}." : ".")),
            PushChannelKind.Gotify => new(kind.ToString(), Name(kind), "Application token",
                $"In Gotify{(policy.Server(kind) is { } gotify ? $" ({gotify})" : string.Empty)}, create an application for SHIP and copy its token.", Secret: true),
            PushChannelKind.Pushover => new(kind.ToString(), Name(kind), "User key", "Your user key, shown at the top of pushover.net after you sign in."),
            PushChannelKind.Telegram => new(kind.ToString(), Name(kind), "Chat id",
                $"Start a chat with {(policy.TelegramBotName?.Trim().TrimStart('@') is { Length: > 0 } bot ? "@" + bot : "the bot your administrator named")}, then enter your chat id (a number; bots such as @userinfobot show it)."),
            _ => new(kind.ToString(), Name(kind), "Phone number", "The number you use Signal with, including the country code, for example +15551234567."),
        };
    }

    public static PushChannelStatus Status(PushChannelsPolicy policy, IEnumerable<PushChannelKind> usable, PushDestinationRead read, ResolvedSession session, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(read);
        ArgumentNullException.ThrowIfNull(session);
        var channels = usable.Select(kind => Option(kind, policy)).ToList();
        var current = read.Destination is { } destination
            ? new PushDestinationInfo(destination.Kind.ToString(), Name(destination.Kind), PushDestinationRules.Shown(destination.Kind, destination.Address), destination.ConfirmedAt)
            : null;
        var recentUntil = session.Ticket.RecentSignInUntil(ConfirmGroup.AccountSecurity, policy.SaveMaxSignInAge);
        return new PushChannelStatus(channels.Count > 0, channels, current, read.Unreadable, recentUntil > now ? recentUntil : null);
    }

    public static PushMessage ConfirmCode(DirectoryAccount account, IssuedCode code) => new(
        "Confirm SHIP notifications",
        $"Your code to confirm this for {account.SamAccountName} is {code.Code}. It expires in {Minutes(OneTimeCodeService.Lifetime)}.",
        Urgent: true);

    public static PushMessage RecoveryCode(DirectoryAccount account, IssuedCode code) => new(
        "Password reset code",
        $"Your code to reset the password of {account.SamAccountName} is {code.Code}. It expires in {Minutes(OneTimeCodeService.Lifetime)}. If you didn't ask for it, ignore this message and tell your administrator.",
        Urgent: true);

    internal static string Minutes(TimeSpan time) => Recovery.RecoveryMail.Minutes(time);
}
