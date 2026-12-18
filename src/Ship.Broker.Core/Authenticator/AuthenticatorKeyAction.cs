using System.Globalization;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Authenticator;

/// <summary>"Check the authenticator key" on the Authenticator app settings: whether the key exists on this DC, and since when.</summary>
public sealed class AuthenticatorKeyAction(IAuthenticatorKey key) : ISettingsAction
{
    public const string Key = "check-authenticator-key";

    public string Section => AuthenticatorPolicy.SectionName;

    public SettingsActionInfo Info { get; } = new(
        Key, "Check the authenticator key", "The secret on this domain controller that encrypts authenticators saved by SHIP.");

    public Task<SettingsActionResult> RunAsync(AdminSession admin, string? input, CancellationToken cancellationToken)
    {
        var status = key.Status;
        var result = !status.Persistent
            ? new SettingsActionResult(false, "This broker keeps the key in memory only, so authenticators saved by SHIP stop working when it restarts.")
            : status.CreatedAt is { } created
                ? new SettingsActionResult(true, string.Create(CultureInfo.InvariantCulture,
                    $"The key is on this domain controller, created {created:MMM d, yyyy}. If it's lost (for example the DC is rebuilt), users set up their authenticator apps again."))
                : new SettingsActionResult(true, "No key yet. The broker creates it when the first user sets up an authenticator app.");
        return Task.FromResult(result);
    }
}
