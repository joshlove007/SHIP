using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;
using Ship.Core.Profile;

namespace Ship.Broker.Core.Profile;

/// <summary><see cref="ProfileOperations.Update"/>: changes allow-listed attributes on the signed-in user's own entry.</summary>
public sealed partial class ProfileUpdateOperation(
    SessionResolver sessions, ProfileWriter writer, IOptionsMonitor<ProfilePolicy> policy, ILogger<ProfileUpdateOperation> logger) : IBrokerOperation
{
    public string Name => ProfileOperations.Update;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<ProfileUpdateRequest>(request, out var input) ||
            input.Values is not { Count: > 0 } values ||
            values.Count > ProfileFields.All.Count)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveAsync(input.Session, cancellationToken) is not { } account)
        {
            return SessionResolver.InvalidSession(request);
        }

        var editable = policy.CurrentValue.Editable;
        var changes = new List<AttributeChange>();
        foreach (var (attribute, value) in values)
        {
            // Only attributes that are both allowed by policy and known (so they have validation) can be written.
            if (ProfileFields.Find(attribute) is not { } field || !editable.Contains(field.Attribute))
            {
                LogUpdateRefused(logger, account.SamAccountName, attribute.Length > 64 ? attribute[..64] : attribute, "not editable");
                return BrokerResponse.Fail(request.Id, ProfileErrorCodes.NotEditable, "That detail can't be changed here.");
            }

            if (changes.Any(change => change.Attribute == field.Attribute))
            {
                return BrokerRequests.InvalidRequest(request);
            }

            var check = ProfileFields.Check(field, value, [ProfileFields.DomainOf(account.UserPrincipalName)]);
            if (!check.IsValid)
            {
                return BrokerResponse.Fail(request.Id, ProfileErrorCodes.InvalidValue, $"{field.Label}: {check.Error}");
            }

            // When recovery email verification arrives with the mail feature, a new otherMailbox is held back here and
            // a code is sent to it instead; it's written only once the code comes back.
            changes.Add(new AttributeChange(field.Attribute, Text: check.Value));
        }

        return ProfileResponses.From(request, await writer.WriteAsync(account, changes, cancellationToken), changes);
    }

    [LoggerMessage(EventId = 5004, Level = LogLevel.Warning, Message = "Profile update refused for {Account}: {Attribute} is {Reason}.")]
    private static partial void LogUpdateRefused(ILogger logger, string account, string attribute, string reason);
}
