using System.Text.Json;
using MudBlazor;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Portal.Components.Settings;
using Ship.Portal.Settings;

namespace Ship.Portal.Oidc;

/// <summary>
/// Under Settings, Apps (sign in with SHIP): each registered app with whether it has a client secret, and New secret for each.
/// The broker makes the secret and keeps only its hash; the portal shows it once in a dialog and keeps it nowhere.
/// </summary>
internal sealed class OidcClientsPanel(SettingsClient settings, BrokerClient broker, ClientAddress address, IDialogService dialogs) : ISettingsPanel
{
    public string Section => "OidcClients";

    public async Task<SettingsPanelContent?> DescribeAsync(SettingsPanelContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var read = await settings.GetAsync(context.User, Section, cancellationToken);
        if (read.Value?.Details.FirstOrDefault(section => section.Key == Section) is not { CanSave: true } section ||
            section.Fields.FirstOrDefault(field => string.Equals(field.Key, "Clients", StringComparison.OrdinalIgnoreCase))?.Value is not { ValueKind: JsonValueKind.Array } clients ||
            clients.GetArrayLength() == 0)
        {
            return null;
        }

        var items = new List<SettingsInfoItem>();
        var actions = new List<SettingsPanelAction>();
        foreach (var client in clients.EnumerateArray())
        {
            if (Text(client, "ClientId") is not { } clientId)
            {
                continue;
            }

            var name = Text(client, "Name") ?? clientId;
            var hasSecret = Text(client, "ClientSecretHash") is not null;
            items.Add(new SettingsInfoItem(name, clientId,
                hasSecret ? "Has a client secret." : "No client secret yet: the app can't sign anyone in until it has one.", Copyable: false));
            actions.Add(new SettingsPanelAction(
                $"New secret for {clientId}",
                (run, _, token) => NewSecretAsync(run, clientId, name, token),
                hasSecret
                    ? $"Makes a new secret for {name} and shows it once. The old one stops working at once, so {name} can't sign anyone in until it has the new one."
                    : $"Makes {name}'s client secret and shows it once.",
                Live: true));
        }

        return new SettingsPanelContent(
            "Client secrets",
            "Each app proves itself to SHIP with a secret SHIP makes. It's shown once; SHIP keeps only its SHA-256 hash.",
            items,
            Actions: actions);
    }

    private async Task<SettingsActionResult> NewSecretAsync(SettingsPanelContext context, string clientId, string name, CancellationToken cancellationToken)
    {
        var result = await broker.CallAsync<OidcClientSecretResult>(
            OidcOperations.NewClientSecret, new OidcClientSecretRequest(ShipClaims.ToSessionRequest(context.User, address), clientId), cancellationToken);
        if (result.Value is not { } secret)
        {
            return new SettingsActionResult(false, result.ErrorCode is OidcErrorCodes.UnknownClient or BrokerErrorCodes.InvalidRequest
                ? result.ErrorMessage ?? Components.Common.ShipText.Describe(result.ErrorCode)
                : Components.Common.ShipText.Describe(result.ErrorCode, result.ErrorMessage));
        }

        var dialog = await dialogs.ShowAsync<SecretOnceDialog>(
            $"Client secret for {name}",
            new DialogParameters<SecretOnceDialog> { { x => x.AppName, name }, { x => x.Secret, secret.Secret } },
            new DialogOptions { MaxWidth = MaxWidth.Small, FullWidth = true, BackdropClick = false, CloseOnEscapeKey = false });
        await dialog.Result;
        return new SettingsActionResult(true, $"{name} has a new client secret; the old one no longer works. Reload this page to see the change.");
    }

    private static string? Text(JsonElement item, string key) =>
        item.ValueKind == JsonValueKind.Object &&
        item.EnumerateObject().FirstOrDefault(property => string.Equals(property.Name, key, StringComparison.OrdinalIgnoreCase)).Value is
            { ValueKind: JsonValueKind.String } value && value.GetString() is { Length: > 0 } text
            ? text
            : null;
}
