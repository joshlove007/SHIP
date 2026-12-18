using Ship.Channel;

namespace Ship.Broker.Core.Profile;

/// <summary>The answers profile operations share.</summary>
internal static class ProfileResponses
{
    public static BrokerResponse From(BrokerRequest request, ProfileWriteOutcome outcome, IEnumerable<AttributeChange> changes) => outcome switch
    {
        ProfileWriteOutcome.Written => BrokerResponse.Ok(request.Id, new ProfileChangeResult([.. changes.Select(change => change.Attribute)])),
        ProfileWriteOutcome.Denied => BrokerResponse.Fail(request.Id, BrokerErrorCodes.Denied,
            "Your account isn't allowed to change this. Ask an administrator."),
        ProfileWriteOutcome.PartlyWritten => BrokerResponse.Fail(request.Id, ProfileErrorCodes.PartlySaved,
            "Some of your changes were saved, but not all of them. Check your details and try again, or ask an administrator."),
        _ => BrokerResponse.Fail(request.Id, ProfileErrorCodes.InvalidValue, "The directory didn't accept that value."),
    };

    public static BrokerResponse PhotoDisabled(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, ProfileErrorCodes.PhotoDisabled, "Changing your photo is turned off for this domain.");
}
