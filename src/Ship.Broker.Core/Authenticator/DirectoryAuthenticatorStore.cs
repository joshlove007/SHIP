using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Profile;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// Authenticators in an attribute on the user (<see cref="AuthenticatorPolicy.Attribute"/>, <c>pwmOtpSecret</c> by default).
/// Users write their own with their own rights when AD lets them, and otherwise (when
/// <see cref="AuthenticatorPolicy.BrokerWritesAttribute"/> allows it) the broker writes that one attribute on their own entry.
/// An admin resetting someone else's only ever uses the admin's rights.
/// </summary>
public sealed partial class DirectoryAuthenticatorStore(
    IAuthenticatorDirectory directory, IOptionsMonitor<AuthenticatorPolicy> policy, ILogger<DirectoryAuthenticatorStore> logger) : IAuthenticatorStore
{
    public AuthenticatorStorage Storage => AuthenticatorStorage.DirectoryAttribute;

    public async Task<string?> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        var values = await directory.ReadAuthenticatorAsync(account, Attribute(policy.CurrentValue), cancellationToken);
        // The attribute is multi-valued in PWM's schema; prefer SHIP's own value if both are somehow there.
        return values.FirstOrDefault(ShipOtpFormat.IsShipFormat) ?? (values.Count > 0 ? values[0] : null);
    }

    public async Task<AuthenticatorWriteOutcome> WriteAsync(DirectoryAccount account, string? value, DirectoryAccount actingAs, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(actingAs);
        var current = policy.CurrentValue;
        var attribute = Attribute(current);
        var outcome = await directory.WriteAuthenticatorAsync(account, attribute, value, actingAs, WriteAs.User, cancellationToken);
        var own = string.Equals(account.Sid, actingAs.Sid, StringComparison.OrdinalIgnoreCase);
        if (outcome == DirectoryWriteOutcome.InsufficientRights && own && current.BrokerWritesAttribute)
        {
            outcome = await directory.WriteAuthenticatorAsync(account, attribute, value, actingAs, WriteAs.Broker, cancellationToken);
            if (outcome == DirectoryWriteOutcome.Written)
            {
                LogWroteWithBrokerRights(logger, account.SamAccountName, attribute);
            }
        }

        return outcome switch
        {
            DirectoryWriteOutcome.Written => AuthenticatorWriteOutcome.Written,
            DirectoryWriteOutcome.InsufficientRights => AuthenticatorWriteOutcome.Denied,
            _ => AuthenticatorWriteOutcome.Failed,
        };
    }

    private static string Attribute(AuthenticatorPolicy current) =>
        current.ValidAttribute ?? throw new InvalidOperationException($"{AuthenticatorPolicy.SectionName}:Attribute in {BrokerPolicy.FileName} isn't a valid attribute name.");

    [LoggerMessage(EventId = 1212, Level = LogLevel.Information, Message = "{Account} can't write {Attribute} themselves, so the broker wrote their authenticator with its own rights.")]
    private static partial void LogWroteWithBrokerRights(ILogger logger, string account, string attribute);
}
