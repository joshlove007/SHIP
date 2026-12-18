using System.Text.Json;
using Ship.Channel;

namespace Ship.Broker.Core.PasswordQuality;

/// <summary>What <see cref="PasswordQualityChecker"/> found: nothing, the rules a password breaks, or that the rules can't be used.</summary>
public sealed record PasswordQualityVerdict(bool RulesUnavailable, IReadOnlyList<PasswordProblem> Problems)
{
    public static PasswordQualityVerdict Allowed { get; } = new(false, []);

    public static PasswordQualityVerdict Unavailable { get; } = new(true, []);

    public bool IsAllowed => !RulesUnavailable && Problems.Count == 0;

    /// <summary>The broken rules' codes, for the event log ("banned_word, breached").</summary>
    public string Codes => RulesUnavailable ? "the password rules can't be used" : string.Join(", ", Problems.Select(problem => problem.Code));

    /// <summary>
    /// The refusal the portal gets: <see cref="PasswordQualityErrorCodes.RulesUnavailable"/>, or <paramref name="code"/> with a
    /// <see cref="PasswordQualityReport"/> naming each broken rule.
    /// </summary>
    public BrokerResponse ToResponse(BrokerRequest request, string code = PasswordQualityErrorCodes.NotAllowed)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (RulesUnavailable)
        {
            return BrokerResponse.Fail(request.Id, PasswordQualityErrorCodes.RulesUnavailable, PasswordQualityChecker.UnavailableMessage);
        }

        return new BrokerResponse(
            request.Id,
            false,
            JsonSerializer.SerializeToElement(new PasswordQualityReport(Problems), ChannelProtocol.JsonOptions),
            code,
            "Choose a different password. " + string.Join(" ", Problems.Select(problem => problem.Message)));
    }
}
