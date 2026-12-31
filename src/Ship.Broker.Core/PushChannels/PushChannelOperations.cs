using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.ContactVerification;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.PushChannels;

/// <summary><see cref="PushChannelOperations.Mine"/>: the channels a user may add, and their own destination (never in full).</summary>
public sealed class PushMineOperation(SessionResolver sessions, PushChannelAccess access) : IBrokerOperation
{
    public string Name => PushChannelOperations.Mine;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        return await sessions.ResolveSessionAsync(input, cancellationToken) is { } session
            ? BrokerResponse.Ok(request.Id, await access.StatusAsync(session, cancellationToken))
            : SessionResolver.InvalidSession(request);
    }
}

/// <summary>What the push channel operations share: the policy, the channels that can send, and the status.</summary>
public sealed class PushChannelAccess(IOptionsMonitor<PushChannelsPolicy> policy, PushSender sender, PushDestinations destinations, TimeProvider timeProvider)
{
    public PushChannelsPolicy Policy => policy.CurrentValue;

    public PushSender Sender => sender;

    public PushDestinations Destinations => destinations;

    public TimeProvider Time => timeProvider;

    /// <summary>The channels a user may add now: on, with what they need to send.</summary>
    public IReadOnlyList<PushChannelKind> Usable(PushChannelsPolicy current) => [.. current.Enabled.Where(kind => sender.CanSend(current, kind))];

    public async Task<PushChannelStatus> StatusAsync(ResolvedSession session, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(session);
        var current = Policy;
        var usable = Usable(current);
        var read = usable.Count == 0 ? PushDestinationRead.None : await destinations.ReadAsync(session.Account, cancellationToken);
        // One confirmed on a server the channel no longer points to isn't used, nor one on a channel that was turned off (or
        // can't send) since: recovery and notices skip it, so the user sets it up again.
        if (read.Destination is { } destination && (!usable.Contains(destination.Kind) || !PushDestinations.IsCurrent(destination, current)))
        {
            read = PushDestinationRead.Failed;
        }

        return PushChannelText.Status(current, usable, read, session, timeProvider.GetUtcNow());
    }

    public bool IsRecent(ResolvedSession session) => session.Ticket.IsRecentSignIn(ConfirmGroup.AccountSecurity, Policy.SaveMaxSignInAge, timeProvider.GetUtcNow());

    public static BrokerResponse ReauthenticationRequired(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, PushChannelErrorCodes.ReauthenticationRequired, "For your security, sign in again before changing where your codes go.");

    public static string Purpose(PushChannelKind kind) => "push-confirm:" + kind;

    /// <summary>What a confirmation code is tied to: the channel, the destination and the server it's sent through.</summary>
    public static string Binding(PushChannelKind kind, string address, PushChannelsPolicy current) =>
        kind + "\n" + address + "\n" + PushSecrets.Endpoint(kind, current);
}

/// <summary>
/// <see cref="PushChannelOperations.SendCode"/>: sends a code to a destination a signed-in user typed. Nothing is saved
/// yet; <see cref="PushConfirmOperation"/> saves it once the code comes back, proving it reaches them.
/// </summary>
public sealed partial class PushSendCodeOperation(
    SessionResolver sessions, PushChannelAccess access, OneTimeCodeService codes, ContactCodeThrottle throttle, ILogger<PushSendCodeOperation> logger) : IBrokerOperation
{
    /// <summary>Codes one account may ask for per hour, whatever the destination.</summary>
    public const int PerAccount = 5;

    /// <summary>Codes one destination may receive per hour, whoever asks.</summary>
    public const int PerDestination = 3;

    public string Name => PushChannelOperations.SendCode;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<PushCodeRequest>(request, out var input) || input.Address is null ||
            PushDestinationRules.Kind(input.Kind) is not { } kind)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveSessionAsync(input.Session, cancellationToken) is not { } session)
        {
            return SessionResolver.InvalidSession(request);
        }

        var account = session.Account;
        var current = access.Policy;
        if (!access.Usable(current).Contains(kind))
        {
            LogNotSent(logger, account.SamAccountName, kind, "the channel is off or not set up");
            return BrokerResponse.Fail(request.Id, PushChannelErrorCodes.Unavailable, $"{PushChannelText.Name(kind)} can't be used right now. Ask your administrator.");
        }

        // One confirm covers sending the code and entering it.
        Sessions.ConfirmFlow.Join($"push:{kind}:{input.Address}");
        if (!access.IsRecent(session))
        {
            LogNotSent(logger, account.SamAccountName, kind, "the sign-in is older than the policy allows for this");
            return PushChannelAccess.ReauthenticationRequired(request);
        }

        if (PushDestinationRules.Normalize(kind, input.Address) is not { } address)
        {
            LogNotSent(logger, account.SamAccountName, kind, "the destination isn't valid");
            return BrokerResponse.Fail(request.Id, PushChannelErrorCodes.InvalidAddress, PushDestinationRules.Problem(kind));
        }

        var purpose = PushChannelAccess.Purpose(kind);
        var binding = PushChannelAccess.Binding(kind, address, current);
        if (codes.IsCoolingDown(purpose, account.Sid, binding))
        {
            return TooSoon(request, account, kind);
        }

        if (!throttle.TryReserve(
                (Key(ContactCodeThrottle.AccountKey(account.Sid)), PerAccount),
                (Key(ContactCodeThrottle.AddressKey(binding)), PerDestination)))
        {
            LogNotSent(logger, account.SamAccountName, kind, "too many codes for this account or destination in the last hour");
            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Throttled, "Too many codes were sent in the last hour. Try again later.");
        }

        if (codes.Issue(purpose, account.Sid, binding) is not { } code)
        {
            return TooSoon(request, account, kind);
        }

        try
        {
            await access.Sender.SendAsync(
                new PushDestination(kind, address, access.Time.GetUtcNow(), PushSecrets.Endpoint(kind, current)), PushChannelText.ConfirmCode(account, code), cancellationToken);
        }
        catch (PushSendException ex)
        {
            codes.Revoke(purpose, account.Sid, code);
            LogSendFailed(logger, account.SamAccountName, kind, ex.Message);
            return BrokerResponse.Fail(request.Id, PushChannelErrorCodes.SendFailed,
                $"We couldn't send a code through {PushChannelText.Name(kind)}. Check what you entered and try again.");
        }

        LogSent(logger, account.SamAccountName, kind);
        return BrokerResponse.Ok(request.Id, new PushCodeSent(PushDestinationRules.Shown(kind, address), OneTimeCodeService.CodeLength, OneTimeCodeService.Lifetime));
    }

    /// <summary>The hourly budgets for push confirmation codes, apart from emailed ones.</summary>
    internal static string Key(string key) => "push:" + key;

    private BrokerResponse TooSoon(BrokerRequest request, DirectoryAccount account, PushChannelKind kind)
    {
        LogNotSent(logger, account.SamAccountName, kind, "a code for this destination was sent less than a minute ago");
        return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Throttled, "We sent you a code less than a minute ago. Wait a minute and ask again.");
    }

    [LoggerMessage(EventId = 6400, Level = LogLevel.Information, Message = "A code to confirm a new {Kind} destination was sent for {Account}.")]
    private static partial void LogSent(ILogger logger, string account, PushChannelKind kind);

    [LoggerMessage(EventId = 6401, Level = LogLevel.Warning, Message = "Code to confirm a new {Kind} destination refused for {Account}: {Reason}.")]
    private static partial void LogNotSent(ILogger logger, string account, PushChannelKind kind, string reason);

    [LoggerMessage(EventId = 6402, Level = LogLevel.Error, Message = "Sending the code to confirm a new {Kind} destination of {Account} failed: {Reason}.")]
    private static partial void LogSendFailed(ILogger logger, string account, PushChannelKind kind, string reason);
}

/// <summary>
/// <see cref="PushChannelOperations.Confirm"/>: checks the code sent by <see cref="PushSendCodeOperation"/> for this account,
/// channel and destination, then saves the destination (replacing any earlier one) and tells the owner by email.
/// </summary>
public sealed partial class PushConfirmOperation(
    SessionResolver sessions, PushChannelAccess access, OneTimeCodeService codes, SecurityNotices notices, ILogger<PushConfirmOperation> logger) : IBrokerOperation
{
    public const string InvalidCodeMessage = "That code didn't work. Check the latest message we sent, or ask for a new code.";

    public string Name => PushChannelOperations.Confirm;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<PushConfirmRequest>(request, out var input) || input.Address is null || input.Code is null ||
            PushDestinationRules.Kind(input.Kind) is not { } kind)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveSessionAsync(input.Session, cancellationToken) is not { } session)
        {
            return SessionResolver.InvalidSession(request);
        }

        var account = session.Account;
        var current = access.Policy;
        if (!access.Usable(current).Contains(kind))
        {
            LogRefused(logger, account.SamAccountName, kind, "the channel is off or not set up");
            return BrokerResponse.Fail(request.Id, PushChannelErrorCodes.Unavailable, $"{PushChannelText.Name(kind)} can't be used right now. Ask your administrator.");
        }

        // One confirm covers sending the code and entering it.
        Sessions.ConfirmFlow.Join($"push:{kind}:{input.Address}");
        if (!access.IsRecent(session))
        {
            LogRefused(logger, account.SamAccountName, kind, "the sign-in is older than the policy allows for this");
            return PushChannelAccess.ReauthenticationRequired(request);
        }

        if (PushDestinationRules.Normalize(kind, input.Address) is not { } address ||
            codes.Verify(PushChannelAccess.Purpose(kind), account.Sid, input.Code, PushChannelAccess.Binding(kind, address, current)) != CodeCheckOutcome.Accepted)
        {
            LogRefused(logger, account.SamAccountName, kind, "wrong, expired or used-up code, or a code for another destination");
            return BrokerResponse.Fail(request.Id, PushChannelErrorCodes.InvalidCode, InvalidCodeMessage);
        }

        if (!await access.Destinations.SaveAsync(account, new PushDestination(kind, address, access.Time.GetUtcNow(), PushSecrets.Endpoint(kind, current)), cancellationToken))
        {
            LogRefused(logger, account.SamAccountName, kind, "the store didn't take it");
            return BrokerResponse.Fail(request.Id, PushChannelErrorCodes.NotSaved, "It couldn't be saved. Ask your administrator to check the broker's event log.");
        }

        LogConfirmed(logger, account.SamAccountName, kind);
        notices.ByOwner(SecurityEvent.PushChannelChanged, account, request);
        session.Ticket.Use?.Finish();
        return BrokerResponse.Ok(request.Id, await access.StatusAsync(session, cancellationToken));
    }

    [LoggerMessage(EventId = 6403, Level = LogLevel.Information, Message = "{Account} confirmed a new {Kind} destination with a code, and it was saved.")]
    private static partial void LogConfirmed(ILogger logger, string account, PushChannelKind kind);

    [LoggerMessage(EventId = 6404, Level = LogLevel.Warning, Message = "Confirming a new {Kind} destination refused for {Account}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, PushChannelKind kind, string reason);
}

/// <summary><see cref="PushChannelOperations.Remove"/>: removes the signed-in user's destination, after a recent sign-in.</summary>
public sealed partial class PushRemoveOperation(SessionResolver sessions, PushChannelAccess access, SecurityNotices notices, ILogger<PushRemoveOperation> logger) : IBrokerOperation
{
    public string Name => PushChannelOperations.Remove;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveSessionAsync(input, cancellationToken) is not { } session)
        {
            return SessionResolver.InvalidSession(request);
        }

        var account = session.Account;
        if (!access.IsRecent(session))
        {
            return PushChannelAccess.ReauthenticationRequired(request);
        }

        if (!await access.Destinations.SaveAsync(account, null, cancellationToken))
        {
            return BrokerResponse.Fail(request.Id, PushChannelErrorCodes.NotSaved, "It couldn't be removed. Ask your administrator to check the broker's event log.");
        }

        LogRemoved(logger, account.SamAccountName);
        notices.ByOwner(SecurityEvent.PushChannelChanged, account, request);
        session.Ticket.Use?.Finish();
        return BrokerResponse.Ok(request.Id, await access.StatusAsync(session, cancellationToken));
    }

    [LoggerMessage(EventId = 6405, Level = LogLevel.Information, Message = "{Account} removed their push destination.")]
    private static partial void LogRemoved(ILogger logger, string account);
}
