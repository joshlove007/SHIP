namespace Ship.Channel;

/// <summary>
/// Push channels in My profile: a user adds a place to get codes and security notices besides email (an ntfy topic, a
/// Gotify app token, a Pushover user key, a Telegram chat or a Signal number), and confirms it with a code sent there
/// before it counts. Password recovery can then send its code there too (<see cref="RecoveryStartRequest.Via"/>).
/// </summary>
public static class PushChannelOperations
{
    /// <summary><see cref="SessionRequest"/> → <see cref="PushChannelStatus"/>: which channels are on, and the user's own (never in full).</summary>
    public const string Mine = "push.mine";

    /// <summary><see cref="PushCodeRequest"/> → <see cref="PushCodeSent"/>: sends a code to a new destination. Nothing is saved yet.</summary>
    public const string SendCode = "push.send";

    /// <summary><see cref="PushConfirmRequest"/> → <see cref="PushChannelStatus"/>: checks the code, then saves the destination.</summary>
    public const string Confirm = "push.confirm";

    /// <summary><see cref="SessionRequest"/> → <see cref="PushChannelStatus"/>: removes the user's destination.</summary>
    public const string Remove = "push.remove";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to push channels.</summary>
public static class PushChannelErrorCodes
{
    /// <summary>Push channels (or that one) are turned off, or the broker can't use them right now.</summary>
    public const string Unavailable = "push_unavailable";

    /// <summary>The destination isn't one the channel takes (a topic, key, chat id or number of the wrong shape).</summary>
    public const string InvalidAddress = "push_invalid_address";

    /// <summary>The code was wrong, expired, used up, or sent for another destination. All of these look the same.</summary>
    public const string InvalidCode = "push_invalid_code";

    /// <summary>The service didn't take the message; the destination may be wrong.</summary>
    public const string SendFailed = "push_send_failed";

    /// <summary>The sign-in is too old for this change; sign in again first.</summary>
    public const string ReauthenticationRequired = "push_reauthentication_required";

    /// <summary>The destination couldn't be saved or removed (the store refused it).</summary>
    public const string NotSaved = "push_not_saved";
}

/// <summary>A channel the admin turned on, and what a user enters for it.</summary>
/// <param name="Kind">The channel's name in the policy: Ntfy, Gotify, Pushover, Telegram or Signal.</param>
/// <param name="Name">The name people know it by, for example "ntfy".</param>
/// <param name="AddressLabel">What to enter, for example "Topic".</param>
/// <param name="AddressHelp">Where to find it.</param>
/// <param name="Secret">The destination works like a password (a Gotify app token): typed hidden and never shown again.</param>
public sealed record PushChannelOption(string Kind, string Name, string AddressLabel, string AddressHelp, bool Secret = false);

/// <summary>The user's confirmed destination, as far as it may be shown.</summary>
/// <param name="Shown">Enough of the destination to recognize it (the end of a key, a topic's first letters), never all of a secret one.</param>
public sealed record PushDestinationInfo(string Kind, string Name, string Shown, DateTimeOffset ConfirmedAt);

/// <param name="Enabled">At least one channel is on.</param>
/// <param name="Unreadable">
/// The user's destination can't be used: it couldn't be read (the store or its key), or it was confirmed on a server the
/// channel no longer points to. It doesn't count until it's set up again.
/// </param>
/// <param name="RecentSignInUntil">Until when changes need no new sign-in, or null when one is needed first.</param>
public sealed record PushChannelStatus(
    bool Enabled,
    IReadOnlyList<PushChannelOption> Channels,
    PushDestinationInfo? Current,
    bool Unreadable,
    DateTimeOffset? RecentSignInUntil);

/// <summary>Payload of <see cref="PushChannelOperations.SendCode"/>.</summary>
public sealed record PushCodeRequest(SessionRequest Session, string Kind, string Address)
{
    // The destination can be a secret (a Gotify app token), so logs only see the channel.
    public override string ToString() => $"{nameof(PushCodeRequest)} {{ Kind = {Kind} }}";
}

/// <summary>Payload of <see cref="PushChannelOperations.Confirm"/>: the same channel and destination, and the code.</summary>
public sealed record PushConfirmRequest(SessionRequest Session, string Kind, string Address, string Code)
{
    public override string ToString() => $"{nameof(PushConfirmRequest)} {{ Kind = {Kind} }}";
}

/// <summary>A code is on its way to the destination.</summary>
public sealed record PushCodeSent(string Shown, int CodeLength, TimeSpan Lifetime);
