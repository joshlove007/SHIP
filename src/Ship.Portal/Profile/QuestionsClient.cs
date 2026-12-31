using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Portal.Embedding;

namespace Ship.Portal.Profile;

/// <summary>Broker calls for setting up your own security questions.</summary>
internal sealed class QuestionsClient(BrokerClient broker, DockChanges changes)
{
    public Task<BrokerResult<SecurityQuestionsStatus>> GetMineAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<SecurityQuestionsStatus>(QuestionsOperations.Mine, ShipClaims.ToSessionRequest(user), cancellationToken);

    public async Task<BrokerResult<SecurityQuestionsStatus>> SaveAsync(ClaimsPrincipal user, IReadOnlyList<SecurityAnswer> answers, string? clientAddress, CancellationToken cancellationToken)
    {
        var result = await broker.CallAsync<SecurityQuestionsStatus>(
            QuestionsOperations.Save, new SecurityQuestionsSaveRequest(ShipClaims.ToSessionRequest(user), answers), cancellationToken, clientAddress: clientAddress);
        if (result.Value is not null)
        {
            changes.Own(user);
        }

        return result;
    }

    /// <summary>What to tell the user when saving didn't work (session and re-sign-in cases are handled by the caller).</summary>
    public static string Explain<T>(BrokerResult<T> result)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(result);
        return result.ErrorCode switch
        {
            QuestionsErrorCodes.InvalidAnswers or QuestionsErrorCodes.Disabled or QuestionsErrorCodes.NotSaved
                when result.ErrorMessage is { Length: > 0 } message => message,
            _ => Components.Common.ShipText.DescribeForEveryone(result.ErrorCode, "Your security questions couldn't be saved. Try again in a moment."),
        };
    }
}
