using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Profile;

namespace Ship.Broker.Core.Questions;

/// <summary>
/// Answers in an attribute on the user (<see cref="SecurityQuestionsPolicy.Attribute"/>, <c>pwmResponseSet</c> by default).
/// Users write their own answers with their own rights when AD lets them, and otherwise the broker writes that one
/// attribute on their own entry for them. An admin clearing someone else's answers only ever uses the admin's rights.
/// </summary>
public sealed partial class DirectoryResponseStore(
    IQuestionsDirectory directory, IOptionsMonitor<SecurityQuestionsPolicy> policy, ILogger<DirectoryResponseStore> logger) : IResponseStore
{
    public ResponseStorage Storage => ResponseStorage.DirectoryAttribute;

    public async Task<string?> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        var values = await directory.ReadResponsesAsync(account, Attribute(), cancellationToken);
        // PWM keeps one record per value; SHIP writes one. Prefer SHIP's own format if both are somehow present.
        return values.FirstOrDefault(value => value.StartsWith(ShipResponseSet.Prefix, StringComparison.Ordinal)) ?? (values.Count > 0 ? values[0] : null);
    }

    public async Task<ResponseWriteOutcome> WriteAsync(DirectoryAccount account, string? value, DirectoryAccount actingAs, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(actingAs);
        var attribute = Attribute();
        var outcome = await directory.WriteResponsesAsync(account, attribute, value, actingAs, WriteAs.User, cancellationToken);
        var own = string.Equals(account.Sid, actingAs.Sid, StringComparison.OrdinalIgnoreCase);
        if (outcome == DirectoryWriteOutcome.InsufficientRights && own)
        {
            // Users usually can't write this attribute themselves (PWM wrote it with its proxy account). The broker
            // writes only this one attribute, only on the user's own entry.
            outcome = await directory.WriteResponsesAsync(account, attribute, value, actingAs, WriteAs.Broker, cancellationToken);
            if (outcome == DirectoryWriteOutcome.Written)
            {
                LogWroteWithBrokerRights(logger, account.SamAccountName, attribute);
            }
        }

        return outcome switch
        {
            DirectoryWriteOutcome.Written => ResponseWriteOutcome.Written,
            DirectoryWriteOutcome.InsufficientRights => ResponseWriteOutcome.Denied,
            _ => ResponseWriteOutcome.Failed,
        };
    }

    private string Attribute() =>
        policy.CurrentValue.ValidAttribute ?? throw new InvalidOperationException($"{SecurityQuestionsPolicy.SectionName}:Attribute in {BrokerPolicy.FileName} isn't a valid attribute name.");

    [LoggerMessage(EventId = 6106, Level = LogLevel.Information, Message = "{Account} can't write {Attribute} themselves, so the broker wrote their security answers with its own rights.")]
    private static partial void LogWroteWithBrokerRights(ILogger logger, string account, string attribute);
}
