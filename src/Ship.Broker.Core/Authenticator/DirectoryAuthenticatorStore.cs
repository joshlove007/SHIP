using Microsoft.Extensions.Options;
using Ship.Broker.Core.Profile;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// Authenticators in an attribute on the user (<see cref="AuthenticatorPolicy.Attribute"/>, <c>pwmOtpSecret</c> by default).
/// Unlike other attributes, users must not write this one themselves: whoever has only their password could then replace
/// or clear their second factor over LDAP. So a user's own authenticator is written by the broker, only on their own entry
/// and only after SHIP checked them (a recent sign-in and a code from the new secret, or a recovery code); an admin
/// resetting someone else's uses the admin's own rights. <see cref="SignInSecondStep"/> refuses sign-ins while an account
/// can write the attribute itself.
/// </summary>
public sealed class DirectoryAuthenticatorStore(IAuthenticatorDirectory directory, IOptionsMonitor<AuthenticatorPolicy> policy) : IAuthenticatorStore
{
    public AuthenticatorStorage Storage => AuthenticatorStorage.DirectoryAttribute;

    public async Task<string?> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        var values = await directory.ReadAuthenticatorAsync(account, Attribute(), cancellationToken);
        // The attribute is multi-valued in PWM's schema; prefer SHIP's own value if both are somehow there.
        return values.FirstOrDefault(ShipOtpFormat.IsShipFormat) ?? (values.Count > 0 ? values[0] : null);
    }

    public async Task<AuthenticatorWriteOutcome> WriteAsync(DirectoryAccount account, string? value, DirectoryAccount actingAs, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(actingAs);
        var own = string.Equals(account.Sid, actingAs.Sid, StringComparison.OrdinalIgnoreCase);
        var outcome = await directory.WriteAuthenticatorAsync(account, Attribute(), value, actingAs, own ? WriteAs.Broker : WriteAs.User, cancellationToken);
        return outcome switch
        {
            DirectoryWriteOutcome.Written => AuthenticatorWriteOutcome.Written,
            DirectoryWriteOutcome.InsufficientRights => AuthenticatorWriteOutcome.Denied,
            _ => AuthenticatorWriteOutcome.Failed,
        };
    }

    private string Attribute() =>
        policy.CurrentValue.ValidAttribute ?? throw new InvalidOperationException($"{AuthenticatorPolicy.SectionName}:Attribute in {BrokerPolicy.FileName} isn't a valid attribute name.");
}
