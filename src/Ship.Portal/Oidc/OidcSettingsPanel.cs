using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Portal.Settings;

namespace Ship.Portal.Oidc;

/// <summary>
/// Under Settings, Apps (sign in with SHIP): where apps find SHIP, whether the provider is on, the published signing keys
/// with their thumbprints (what apps pin), and the two rotation steps, Prepare next key and Switch now. In direct LDAP mode
/// it shows nothing: the warning at the top of the section says why there's no provider.
/// </summary>
internal sealed class OidcSettingsPanel(BrokerClient broker, ClientAddress address, OidcIssuer issuer, OidcKeyCache cache) : ISettingsPanel
{
    public string Section => "OidcClients";

    public async Task<SettingsPanelContent?> DescribeAsync(SettingsPanelContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var result = await broker.CallAsync<OidcKeySet>(OidcOperations.GetKeys, null, cancellationToken);
        if (result.ErrorCode == OidcErrorCodes.Unavailable)
        {
            return null;
        }

        var items = new List<SettingsInfoItem>
        {
            new("Ship__Hosting__PublicUrl", issuer.Value ?? "Not set",
                issuer.Problem ?? "Apps find SHIP at this address. The issuer above must be exactly the same.", Copyable: issuer.Problem is null),
        };
        var actions = new List<SettingsPanelAction>();
        if (result.Value is not { } keys)
        {
            items.Add(new SettingsInfoItem("Status", result.ErrorCode == OidcErrorCodes.NotConfigured
                ? "Off until the issuer is set and saved."
                : $"SHIP couldn't read the signing keys from the broker: {result.ErrorMessage ?? Components.Common.ShipText.Describe(result.ErrorCode)}", Copyable: false));
            return Content(items, actions);
        }

        if (issuer.Problem is not null || !string.Equals(keys.Issuer, issuer.Value, StringComparison.Ordinal))
        {
            items.Add(new SettingsInfoItem("Status", "Off: the issuer above isn't exactly Ship__Hosting__PublicUrl, so discovery and the key set answer 404.", Copyable: false));
        }
        else
        {
            items.Add(new SettingsInfoItem("Discovery", keys.Issuer + OidcEndpoints.DiscoveryPath, "What apps are set up with. Sign-in itself arrives in the next release."));
            items.Add(new SettingsInfoItem("Key set (JWKS)", keys.Issuer + OidcEndpoints.JwksPath));
        }

        foreach (var key in keys.Keys)
        {
            items.Add(key.Status switch
            {
                OidcKeyStatus.Next => new SettingsInfoItem("Next key (announced)", key.Kid,
                    $"Pin this thumbprint in apps that pin keys. Switch now is possible from {key.SwitchableAt:yyyy-MM-dd HH:mm} UTC."),
                OidcKeyStatus.Retiring => new SettingsInfoItem("Replaced key", key.Kid,
                    $"No longer signs. Published until {key.PublishedUntil:yyyy-MM-dd HH:mm} UTC, then deleted."),
                _ => new SettingsInfoItem("Current key", key.Kid, $"Signs every token. Made {key.CreatedAt:yyyy-MM-dd HH:mm} UTC; the thumbprint is its kid."),
            });
        }

        actions.Add(keys.Keys.Any(key => key.Status == OidcKeyStatus.Next)
            ? new SettingsPanelAction("Switch now", (run, _, token) => ChangeAsync(run, OidcOperations.SwitchKey, token),
                "The announced key signs from now on. The old one stays published while tokens it signed can still be checked.", Live: true)
            : new SettingsPanelAction("Prepare next key", (run, _, token) => ChangeAsync(run, OidcOperations.PrepareNextKey, token),
                "Publishes a new key next to the current one, so apps that pin keys can add its thumbprint before Switch now.", Live: true));
        return Content(items, actions);
    }

    private static SettingsPanelContent Content(List<SettingsInfoItem> items, List<SettingsPanelAction> actions) => new(
        "Signing key",
        "SHIP signs for apps with a key that never leaves the domain controller. Apps that pin keys pin these thumbprints.",
        items,
        Actions: actions);

    private async Task<SettingsActionResult> ChangeAsync(SettingsPanelContext context, string operation, CancellationToken cancellationToken)
    {
        var result = await broker.CallAsync<OidcKeyChangeResult>(
            operation, new OidcAdminRequest(ShipClaims.ToSessionRequest(context.User, address)), cancellationToken);
        cache.Invalidate();
        if (result.Value is { } changed)
        {
            return new SettingsActionResult(true, changed.Message + " Reload this page to see the keys.");
        }

        return new SettingsActionResult(false, result.ErrorCode is OidcErrorCodes.KeyChangeRefused or OidcErrorCodes.KeyUnavailable or OidcErrorCodes.NotConfigured
            ? result.ErrorMessage ?? Components.Common.ShipText.Describe(result.ErrorCode)
            : Components.Common.ShipText.Describe(result.ErrorCode, result.ErrorMessage));
    }
}
