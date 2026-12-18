using Microsoft.Extensions.Logging;
using Ship.Channel;

namespace Ship.Broker.Core.PasswordQuality;

/// <summary>
/// SHIP's password rules for a password an admin chooses for someone else: a reset, a new user from the New user wizard and
/// a copied user. <see cref="PasswordRulesPolicy.AdminResets"/> decides for all of them: the rules are enforced, only
/// warned about (the admin may go ahead after seeing the problems, which event 1303 records), or not applied. Without
/// usable rules SHIP can't tell whether they'd warn or refuse, so it refuses. Callers check the admin and the target first,
/// so this says nothing to anyone else.
/// </summary>
public sealed partial class AdminPasswordScreen(PasswordQualityChecker quality, ILogger<AdminPasswordScreen> logger)
{
    /// <summary>There are fewer rules than this; a longer list isn't one the portal showed.</summary>
    public const int MaxAcceptedProblems = 16;

    /// <summary>Why the password can't be used yet: the response to send and the reason for the log.</summary>
    public sealed record Refusal(Func<BrokerRequest, BrokerResponse> Respond, string Reason);

    /// <summary>Whether a list of accepted problem codes from the portal has the shape the portal sends.</summary>
    public static bool IsValidAccept(IReadOnlyList<string>? accept) =>
        accept is null || (accept.Count <= MaxAcceptedProblems && accept.All(code => code is { Length: > 0 and <= 64 }));

    /// <summary>
    /// Null when <paramref name="password"/> may be used. <paramref name="accept"/> holds the problem codes the admin was
    /// warned about and chose to accept; only problems among them are let through, and only when the policy warns.
    /// </summary>
    /// <param name="flow">Where the password is being set, for the event log ("admin reset by kim", "new user by kim").</param>
    public async Task<Refusal?> CheckAsync(string admin, PasswordOwner owner, string password, string flow, IReadOnlyList<string>? accept, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(owner);
        var rules = quality.Rules;
        if (rules?.AdminResets == AdminResetRules.Off)
        {
            return null;
        }

        var verdict = await quality.CheckAsync(rules, password, owner, flow, cancellationToken);
        if (verdict.IsAllowed)
        {
            return null;
        }

        if (verdict.RulesUnavailable || rules!.AdminResets == AdminResetRules.Enforce)
        {
            return new Refusal(request => verdict.ToResponse(request), "the new password breaks the password rules: " + verdict.Codes);
        }

        // Only what the admin was shown counts as accepted: a problem found now that wasn't in the warning (say the breach
        // check worked this time) is warned about again.
        if (accept is { Count: > 0 } && verdict.Problems.All(problem => accept.Contains(problem.Code, StringComparer.Ordinal)))
        {
            LogAccepted(logger, admin, owner.Label, flow, verdict.Codes);
            return null;
        }

        return new Refusal(request => verdict.ToResponse(request, PasswordQualityErrorCodes.Warning),
            "the new password breaks the password rules, so the admin was asked to confirm it: " + verdict.Codes);
    }

    [LoggerMessage(EventId = 1303, Level = LogLevel.Warning, Message = "Admin {Admin} chose a password for {Account} ({Flow}) that breaks the password rules ({Problems}) after being warned.")]
    private static partial void LogAccepted(ILogger logger, string admin, string account, string flow, string problems);
}
