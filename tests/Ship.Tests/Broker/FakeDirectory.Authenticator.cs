using Ship.Broker.Core;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Profile;

namespace Ship.Tests.Broker;

// Authenticators in a user attribute (pwmOtpSecret by default).
internal sealed partial class FakeDirectory : IAuthenticatorDirectory
{
    /// <summary>The stored value of the authenticator attribute per SID.</summary>
    public Dictionary<string, string> AuthenticatorValues { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Accounts AD lets write their own authenticator attribute, which SHIP must refuse to trust.</summary>
    public HashSet<string> MayWriteOwnAuthenticator { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Every write: "target attribute by actor as User|Broker".</summary>
    public List<string> AuthenticatorWrites { get; } = [];

    public Task<IReadOnlyList<string>> ReadAuthenticatorAsync(DirectoryAccount account, string attribute, CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyList<string>>(AuthenticatorValues.TryGetValue(account.Sid, out var value) ? [value] : []);

    public Task<bool> CanWriteOwnAuthenticatorAsync(DirectoryAccount account, string attribute, CancellationToken cancellationToken) =>
        Task.FromResult(MayWriteOwnAuthenticator.Contains(account.Sid));

    public Task<DirectoryWriteOutcome> WriteAuthenticatorAsync(
        DirectoryAccount account, string attribute, string? value, DirectoryAccount actingAs, WriteAs writeAs, CancellationToken cancellationToken)
    {
        AuthenticatorWrites.Add($"{account.SamAccountName} {attribute} by {actingAs.SamAccountName} as {writeAs}");
        var own = account.Sid == actingAs.Sid;
        var allowed = writeAs == WriteAs.Broker
            ? own
            : own ? MayWriteOwnAuthenticator.Contains(account.Sid) : GroupMembers[AdminGroup].Contains(actingAs.Sid);
        if (!allowed)
        {
            return Task.FromResult(DirectoryWriteOutcome.InsufficientRights);
        }

        if (value is null)
        {
            AuthenticatorValues.Remove(account.Sid);
        }
        else
        {
            AuthenticatorValues[account.Sid] = value;
        }

        return Task.FromResult(DirectoryWriteOutcome.Written);
    }
}
