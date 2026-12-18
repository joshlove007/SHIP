using Ship.Channel;

namespace Ship.Broker.Core.People;

/// <summary>Answers the people operations share.</summary>
internal static class PeopleOperationText
{
    /// <summary>The same answer for "no such person", "hidden by the policy" and "you can't read them".</summary>
    public static BrokerResponse NotFound(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, PeopleErrorCodes.NotFound, "That person wasn't found.");
}
