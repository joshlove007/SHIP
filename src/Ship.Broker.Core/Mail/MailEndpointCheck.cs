using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Mail;

/// <summary>
/// Refuses a Mail change that points the stored password somewhere else: a new server, port, encryption or username needs the
/// password entered again (or cleared) in the same save. Otherwise an admin could send the stored password to a server of
/// their choosing.
/// </summary>
public sealed class MailEndpointCheck(IEnumerable<ISettingSecret> secrets) : ISettingsCheck
{
    public Task<IReadOnlyList<SettingFieldError>> CheckAsync(SettingsChange change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);
        var password = secrets.FirstOrDefault(secret =>
            string.Equals(secret.Section, MailPolicy.SectionName, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(secret.Setting, nameof(MailPolicy.Password), StringComparison.OrdinalIgnoreCase));
        IReadOnlyList<SettingFieldError> result =
            change is { Policy: MailPolicy now, Previous: MailPolicy before } &&
            password?.IsSet == true &&
            !change.ChangedSecrets.Contains(nameof(MailPolicy.Password), StringComparer.OrdinalIgnoreCase) &&
            MailCredentials.Endpoint(now) != MailCredentials.Endpoint(before)
                ? [new SettingFieldError(nameof(MailPolicy.Password),
                    "You changed the server, port, encryption or username. Enter the password again for the new server (or clear it) to save.")]
                : [];
        return Task.FromResult(result);
    }
}
