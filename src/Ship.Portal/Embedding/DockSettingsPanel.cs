using Ship.Channel;
using Ship.Portal.Settings;

namespace Ship.Portal.Embedding;

/// <summary>
/// Under the Docking settings: the paired portals, each with Unpair, and the origins the container's settings allow
/// (<c>Ship__Hosting__FrameAncestors</c>), which only change there.
/// </summary>
internal sealed class DockSettingsPanel(DockHosts hosts, FrameAncestors ancestors, DockPairing pairing, ILogger<DockPairing> logger) : ISettingsPanel
{
    public string Section => DockPairing.Section;

    public async Task<SettingsPanelContent?> DescribeAsync(SettingsPanelContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        await hosts.RefreshNowAsync();
        var items = new List<SettingsInfoItem>();
        var actions = new List<SettingsPanelAction>();
        foreach (var host in hosts.Current)
        {
            items.Add(new SettingsInfoItem(
                host.Name.Length > 0 ? host.Name : host.Origin,
                host.Origin,
                $"Capabilities: {(host.Capabilities.Count == 0 ? "none" : string.Join(", ", host.Capabilities))}. " +
                (host.Capabilities.Contains(Ship.Core.Dock.DockProtocol.Capabilities.Surfaces)
                    ? $"Surfaces: {(host.Surfaces.Count == 0 ? "none" : string.Join(", ", host.Surfaces))}. "
                    : string.Empty) +
                $"Search covers {(host.DirectorySearch ? "pages and the directory" : "pages only")}. " +
                $"Admin console: {(host.AllowConsole && ancestors.Scope == FrameScope.All ? "allowed" : "not allowed")}. " +
                $"Account and password pages: {(host.AccountPages ? "allowed" : "not allowed, they open in SHIP's own window")}." +
                (host.OpenInside
                    ? $" SHIP always opens inside it, at {host.Origin}{host.Tab} (add ?{OpenInPortal.StandaloneParameter}=1 to a SHIP address to use SHIP by itself)."
                    : string.Empty),
                Copyable: false));
            var origin = host.Origin;
            // The container's settings may allow the same origin to frame SHIP: unpairing then removes only its Dock grants.
            var stillConfigured = ancestors.Configured.Contains(origin, StringComparer.OrdinalIgnoreCase);
            actions.Add(new SettingsPanelAction(
                $"Unpair {origin}",
                async (run, _, token) =>
                {
                    var outcome = await pairing.UnpairAsync(run.User, origin, token);
                    if (outcome.Saved)
                    {
                        if (!outcome.Removed)
                        {
                            return new SettingsActionResult(true, $"{origin} isn't paired any more. Reload this page to see the list.");
                        }

                        DockEndpoints.LogUnpaired(logger, run.User.Identity?.Name ?? "someone", origin);
                        DockEndpoints.LogOpenInsideChanges(logger, run.User.Identity?.Name ?? "someone", outcome.OpenInside);
                        // Unpairing also ends the account and password pages there, which is recorded on its own (as from the editor).
                        if (outcome.RemovedAccountPages)
                        {
                            DockEndpoints.LogAccountPagesStopped(logger, run.User.Identity?.Name ?? "someone", origin);
                        }
                        return new SettingsActionResult(true, stillConfigured
                            ? $"{origin} is unpaired and loses its Dock capabilities. It can still show SHIP because Ship__Hosting__FrameAncestors allows it: remove it there too. Reload this page to see the list."
                            : $"{origin} is unpaired. It can't show SHIP from its next page load. Reload this page to see the list.");
                    }

                    return new SettingsActionResult(false, outcome.Problem ?? Components.Common.ShipText.Describe(outcome.ErrorCode));
                },
                stillConfigured
                    ? $"{origin} loses its Dock capabilities, but Ship__Hosting__FrameAncestors still lets it show SHIP until it's removed there."
                    : $"{origin} won't be able to show SHIP inside it any more. People can still open SHIP directly.",
                NeedsSavedSettings: false,
                Live: true));
        }

        foreach (var origin in ancestors.Configured)
        {
            items.Add(new SettingsInfoItem(origin, "Allowed by the container's settings",
                "Set with Ship__Hosting__FrameAncestors, so it's changed there. It may frame SHIP but isn't paired, so it gets no Dock capabilities.",
                Copyable: false));
        }

        return new SettingsPanelContent(
            items.Count == 0 ? "No portals can show SHIP" : "Portals that can show SHIP",
            "A portal is paired when an admin approves its Connect request on SHIP's own pairing page. Inside a frame people can't see SHIP's address, so keep only portals you run. Change what each may show under Paired portals above (Allow the admin console, Account and password pages).",
            items,
            Actions: actions);
    }
}
