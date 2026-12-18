using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary>
/// A check on a change about to be saved that the policy class can't make itself, because it needs the directory or the
/// admin (for example: don't let admins lock themselves out of Settings). Errors stop the save.
/// </summary>
public interface ISettingsCheck
{
    Task<IReadOnlyList<SettingFieldError>> CheckAsync(SettingsChange change, CancellationToken cancellationToken);
}

/// <summary>A section's new values, already valid on their own, and the admin saving them.</summary>
/// <param name="Policy">The new policy object, of the section's policy class.</param>
public sealed record SettingsChange(string Section, object Policy, AdminSession Admin);
