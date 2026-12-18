using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary>
/// Something an admin can do from a settings section besides saving it, such as sending a test email. The Settings area
/// shows it as a button on the section; the broker has already checked the admin when <see cref="RunAsync"/> is called.
/// </summary>
public interface ISettingsAction
{
    /// <summary>The policy section it belongs to, for example <c>Mail</c>.</summary>
    string Section { get; }

    SettingsActionInfo Info { get; }

    Task<SettingsActionResult> RunAsync(AdminSession admin, string? input, CancellationToken cancellationToken);
}
