using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.ContactVerification;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;
using Ship.Core.Profile;

namespace Ship.Broker.Core.Profile;

/// <summary>
/// <see cref="ProfileOperations.Update"/>: changes allow-listed attributes on the signed-in user's own entry. When
/// <see cref="ProfilePolicy.VerifyRecoveryEmail"/> is required, a new recovery email goes through
/// <see cref="ContactVerificationOperations.SendProfileCode"/> instead; removing it is still done here.
/// </summary>
public sealed partial class ProfileUpdateOperation(
    SessionResolver sessions, ProfileWriter writer, RecoveryEmailNotice notice, SecurityNotices notices, IOptionsMonitor<ProfilePolicy> policy, TimeProvider timeProvider, ILogger<ProfileUpdateOperation> logger) : IDirectoryWriteOperation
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

        if (await sessions.ResolveSessionAsync(input.Session, cancellationToken) is not { } session)
        {
            return SessionResolver.InvalidSession(request);
        }

        var account = session.Account;
        var current = policy.CurrentValue;
        var editable = current.Editable;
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

            if (field.Attribute == ProfileAttributes.RecoveryEmail && check.Value is not null && current.VerifyRecoveryEmail == VerificationMode.Required)
            {
                LogVerificationRequired(logger, account.SamAccountName);
                return BrokerResponse.Fail(request.Id, ProfileErrorCodes.VerificationRequired,
                    "A new recovery email has to be confirmed with a code we send to it.");
            }

            changes.Add(new AttributeChange(field.Attribute, Text: check.Value));
        }

        if (changes.Any(change => ProfileRecovery.Covers(change.Attribute)) &&
            ProfileRecovery.RefuseStale(request, session, current, timeProvider, logger) is { } stale)
        {
            return stale;
        }

        var recoveryEmail = changes.FirstOrDefault(change => change.Attribute == ProfileAttributes.RecoveryEmail);
        var previous = recoveryEmail is null ? null : await notice.ReadPreviousAsync(account, cancellationToken);
        var written = await writer.WriteAsync(account, changes, cancellationToken);
        if (recoveryEmail is not null && written.Written.Contains(recoveryEmail.Attribute, StringComparer.OrdinalIgnoreCase))
        {
            notice.AfterWrite(account, previous, recoveryEmail.Text);
        }

        // Only what was saved: when the broker's part of a change failed, the rest wasn't changed and isn't announced.
        notices.ContactChanged(account, request, written.Written);
        return ProfileResponses.From(request, written.Outcome, changes);
    }

    [LoggerMessage(EventId = 5106, Level = LogLevel.Warning, Message = "Profile update refused for {Account}: a new recovery email has to be confirmed with a code (Profile:VerifyRecoveryEmail).")]
    private static partial void LogVerificationRequired(ILogger logger, string account);

    [LoggerMessage(EventId = 5004, Level = LogLevel.Warning, Message = "Profile update refused for {Account}: {Attribute} is {Reason}.")]
    private static partial void LogUpdateRefused(ILogger logger, string account, string attribute, string reason);
}
