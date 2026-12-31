using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Updates;

/// <summary>Updating the broker from the portal (the <c>BrokerUpdates</c> section of policy.json).</summary>
[SettingsSection("Broker updates", Description = "Lets an admin update this broker from the portal's banner with one click. The broker only installs a newer SHIP release from GitHub whose files are signed with SHIP's release key, and puts the old version back if the new one doesn't connect.", Order = 26)]
public sealed class BrokerUpdatePolicy
{
    public const string SectionName = "BrokerUpdates";

    [Display(Name = "Allow updates from the portal", Description = "Admins who confirm it's them can select Update now on the portal's banner. Turn it off to update only by running the install command on the broker's computer.", Order = 10)]
    public bool AllowFromPortal { get; set; } = true;

    [Display(Name = "Check for new releases daily", Description = "Once a day the broker asks GitHub for the newest release's signed manifest and reports when there is a newer one. It never installs anything on its own. The broker's computer needs to reach github.com (through the system proxy, if there is one).", Order = 20)]
    public bool CheckDaily { get; set; }
}
