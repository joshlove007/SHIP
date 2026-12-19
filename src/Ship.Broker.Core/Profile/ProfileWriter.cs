using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Ship.Broker.Core.Profile;

/// <summary>
/// Writes to the signed-in user's own entry: as the user first, and with the broker's rights only for attributes in
/// <see cref="ProfilePolicy.BrokerWritableAttributes"/> that the user isn't allowed to write. The object is always the
/// account behind the session; nothing in a request can point a write elsewhere.
/// </summary>
public sealed partial class ProfileWriter(IProfileDirectory directory, IOptionsMonitor<ProfilePolicy> policy, ILogger<ProfileWriter> logger)
{
    /// <summary>Writes <paramref name="changes"/>, and says which of them were saved, so callers only announce those.</summary>
    public async Task<ProfileWriteResult> WriteAsync(DirectoryAccount account, IReadOnlyList<AttributeChange> changes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(changes);
        var outcome = await directory.WriteOwnAttributesAsync(account, changes, WriteAs.User, cancellationToken);
        if (outcome != DirectoryWriteOutcome.InsufficientRights)
        {
            return Finish(account, changes, outcome, WriteAs.User);
        }

        // AD doesn't say which attribute was the problem, so split by what the broker may write on the user's behalf.
        var brokerWritable = policy.CurrentValue.BrokerWritable;
        var forBroker = changes.Where(change => brokerWritable.Contains(change.Attribute)).ToList();
        var userOnly = changes.Where(change => !brokerWritable.Contains(change.Attribute)).ToList();
        if (forBroker.Count == 0)
        {
            return Finish(account, changes, outcome, WriteAs.User);
        }

        if (userOnly.Count > 0)
        {
            // Nothing has been written yet, so if these fail too the whole request is refused with nothing changed.
            outcome = await directory.WriteOwnAttributesAsync(account, userOnly, WriteAs.User, cancellationToken);
            if (outcome != DirectoryWriteOutcome.Written)
            {
                return Finish(account, userOnly, outcome, WriteAs.User);
            }

            LogWritten(logger, account.SamAccountName, userOnly);
        }

        outcome = await directory.WriteOwnAttributesAsync(account, forBroker, WriteAs.Broker, cancellationToken);
        if (outcome != DirectoryWriteOutcome.Written)
        {
            var failed = Finish(account, forBroker, outcome, WriteAs.Broker);
            // The user's part is already in the directory, so say so instead of reporting a clean failure.
            return userOnly.Count > 0 ? new ProfileWriteResult(ProfileWriteOutcome.PartlyWritten, Names(userOnly)) : failed;
        }

        LogWroteWithBrokerRights(logger, account.SamAccountName, forBroker);
        return new ProfileWriteResult(ProfileWriteOutcome.Written, Names(changes));
    }

    private static string[] Names(IEnumerable<AttributeChange> changes) => [.. changes.Select(change => change.Attribute)];

    private ProfileWriteResult Finish(DirectoryAccount account, IReadOnlyList<AttributeChange> changes, DirectoryWriteOutcome outcome, WriteAs writeAs)
    {
        switch (outcome)
        {
            case DirectoryWriteOutcome.Written:
                LogWritten(logger, account.SamAccountName, changes);
                return new ProfileWriteResult(ProfileWriteOutcome.Written, Names(changes));
            case DirectoryWriteOutcome.InsufficientRights:
                LogRefused(logger, account.SamAccountName, changes, writeAs == WriteAs.User
                    ? "the account may not write them and they aren't in Profile:BrokerWritableAttributes"
                    : "the broker itself lacks the rights");
                return new ProfileWriteResult(ProfileWriteOutcome.Denied, []);
            default:
                LogRefused(logger, account.SamAccountName, changes, "the directory refused the values");
                return new ProfileWriteResult(ProfileWriteOutcome.Refused, []);
        }
    }

    [LoggerMessage(EventId = 5001, Level = LogLevel.Information, Message = "{Account} updated their own {Attributes}.")]
    private static partial void LogWritten(ILogger logger, string account, IEnumerable<AttributeChange> attributes);

    [LoggerMessage(EventId = 5002, Level = LogLevel.Information, Message = "{Account} can't write {Attributes} themselves, so the broker wrote them with its own rights (Profile:BrokerWritableAttributes).")]
    private static partial void LogWroteWithBrokerRights(ILogger logger, string account, IEnumerable<AttributeChange> attributes);

    [LoggerMessage(EventId = 5003, Level = LogLevel.Warning, Message = "Profile change of {Attributes} refused for {Account}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, IEnumerable<AttributeChange> attributes, string reason);
}
