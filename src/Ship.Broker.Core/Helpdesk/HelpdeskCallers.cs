using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// What the caller checks share: the helpdesk check, the method turned on and used by an allowed action, the target read as
/// the helpdesk user and not protected, the hourly budget of checks, and recording (and auditing) a check that passed.
/// </summary>
public sealed partial class HelpdeskCallers(
    HelpdeskGate gate,
    HelpdeskTargets targets,
    HelpdeskVerifications verifications,
    HelpdeskThrottle throttle,
    HelpdeskActions actions,
    SecurityQuestions questions,
    ILogger<HelpdeskCallers> logger)
{
    /// <summary>Who is checking whom, under which policy.</summary>
    public sealed record Context(HelpdeskSession Helpdesk, HelpdeskPolicy Policy, HelpdeskTarget Target);

    /// <param name="counts">Whether this takes one from the helpdesk user's hourly budget of checks (sending or checking, not showing questions).</param>
    public async Task<(Context? Context, BrokerResponse? Refusal)> EnterAsync(
        BrokerRequest request, SessionRequest? session, string? targetText, HelpdeskVerificationMethod method, bool counts, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (HelpdeskActions.ParseTarget(targetText) is not { } target)
        {
            return (null, BrokerRequests.InvalidRequest(request));
        }

        var (helpdesk, refusal) = await gate.EnterAsync(request, session, cancellationToken);
        if (helpdesk is null)
        {
            return (null, refusal);
        }

        var policy = gate.Policy;
        var name = helpdesk.Account.SamAccountName;
        var how = HelpdeskVerifications.Describe(method);
        if (!policy.Uses(method))
        {
            LogFailed(logger, name, target.ToString(), how, "that way of checking isn't turned on, or counts for no action the helpdesk may take");
            return (null, BrokerResponse.Fail(request.Id, HelpdeskErrorCodes.MethodUnavailable, "That way of checking the caller isn't turned on here."));
        }

        if (await targets.ReadAsync(helpdesk.Account, policy, target, cancellationToken) is not { } user)
        {
            LogFailed(logger, name, target.ToString(), how, "no such user, not visible to the helpdesk user, or outside the helpdesk's OUs");
            return (null, HelpdeskActions.NotFound(request));
        }

        if (user.Refusal is { } refused)
        {
            LogFailed(logger, name, user.Label, how, user.RefusalReason ?? "the helpdesk may not change it");
            return (null, BrokerResponse.Fail(request.Id, HelpdeskErrorCodes.Protected, refused));
        }

        if (counts && !throttle.TryTake((HelpdeskThrottle.ChecksKey(helpdesk.Account.Sid), policy.MaxVerificationsPerHour)))
        {
            LogFailed(logger, name, user.Label, how, $"more than {policy.MaxVerificationsPerHour} checks in an hour");
            return (null, BrokerResponse.Fail(request.Id, BrokerErrorCodes.Throttled, "You've reached the helpdesk's limit of caller checks for this hour. Try again later."));
        }

        return (new Context(helpdesk, policy, user), null);
    }

    /// <summary>Records the check and answers with the card, which now shows it.</summary>
    public async Task<BrokerResponse> PassedAsync(BrokerRequest request, Context context, HelpdeskVerificationMethod method, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(context);
        var (helpdesk, policy, target) = context;
        var how = HelpdeskVerifications.Describe(method);
        if (!verifications.Record(helpdesk.Account.Sid, target.Sid, method, policy.VerificationLifetime))
        {
            LogFailed(logger, helpdesk.Account.SamAccountName, target.Label, how, "too many checks are being remembered right now");
            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Busy, "The broker is busy. Try again in a moment.");
        }

        LogVerified(logger, helpdesk.Account.SamAccountName, target.Label, how);
        return BrokerResponse.Ok(request.Id, await actions.CardAsync(helpdesk.Account, policy, target, cancellationToken));
    }

    public BrokerResponse Failed(BrokerRequest request, Context context, HelpdeskVerificationMethod method, string code, string message, string reason)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(context);
        var how = HelpdeskVerifications.Describe(method);
        LogFailed(logger, context.Helpdesk.Account.SamAccountName, context.Target.Label, how, reason);
        return BrokerResponse.Fail(request.Id, code, message);
    }

    /// <summary>
    /// The questions to ask: the same ones recovery would ask this user (picked the same way, so asking again doesn't bring
    /// easier ones), or null when questions are off or they have too few answers. A store that can't be read counts as none.
    /// </summary>
    public async Task<IReadOnlyList<StoredResponse>?> QuestionsAsync(Context context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (questions.PolicyOrNull is not { Enabled: true })
        {
            return null;
        }

        var account = context.Target.Account;
        try
        {
            var (set, raw) = await questions.ReadAsync(account, cancellationToken);
            return set is null ? null : questions.Select(account, set, raw!);
        }
#pragma warning disable CA1031 // Any store failure counts as no answers to ask.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogQuestionsUnreadable(logger, ex, account.SamAccountName);
            return null;
        }
    }

    [LoggerMessage(EventId = 7563, Level = LogLevel.Information, Message = "Helpdesk {Helpdesk}: the caller for {Target} was checked with {Method}.")]
    private static partial void LogVerified(ILogger logger, string helpdesk, string target, string method);

    [LoggerMessage(EventId = 7564, Level = LogLevel.Warning, Message = "Helpdesk {Helpdesk}: checking the caller for {Target} with {Method} refused: {Reason}.")]
    private static partial void LogFailed(ILogger logger, string helpdesk, string target, string method, string reason);

    [LoggerMessage(EventId = 7576, Level = LogLevel.Error, Message = "The helpdesk couldn't read the security answers of {Account}, so they can't be used to check the caller.")]
    private static partial void LogQuestionsUnreadable(ILogger logger, Exception exception, string account);
}
