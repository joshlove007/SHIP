using System.Text.Json;
using System.Text.Json.Nodes;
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
        if (read.Value?.Details.FirstOrDefault(section => section.Key == Section) is not { CanSave: true } section)
        {
            return null;
        }

        var items = new List<SettingsInfoItem>();
        var actions = new List<SettingsPanelAction>
        {
            new("Add a common app", (run, _, token) => AddAppAsync(run, token),
                "Grafana, Immich, Nextcloud or Proxmox VE: adds it to the list, makes its secret and shows what to type into the app.",
                Changes: true),
        };
        foreach (var client in Clients(section))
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
            "Apps and client secrets",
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

    private async Task<SettingsActionResult> AddAppAsync(SettingsPanelContext context, CancellationToken cancellationToken)
    {
        var dialog = await dialogs.ShowAsync<AddAppDialog>(
            "Add a common app",
            new DialogParameters<AddAppDialog>
            {
                { x => x.AddApp, (preset, appAddress, clientId, groups) => SaveAppAsync(context, preset, appAddress, clientId, groups, cancellationToken) },
            },
            new DialogOptions { MaxWidth = MaxWidth.Small, FullWidth = true, BackdropClick = false, CloseOnEscapeKey = false });
        return await dialog.Result is { Canceled: false, Data: string name }
            ? new SettingsActionResult(true, $"{name} can sign people in with SHIP. Reload this page to see it in the list.")
            : new SettingsActionResult(true, "Closed without finishing. An app shows in the list only if it was saved.");
    }

    /// <summary>Adds the app to the saved list, then makes its client secret: what to type into the app, or what went wrong.</summary>
    internal async Task<(IReadOnlyList<Apps.AppSetting>? Settings, string? Error)> SaveAppAsync(
        SettingsPanelContext context, AppPreset preset, string appAddress, string clientId, IReadOnlyList<string> groups, CancellationToken cancellationToken)
    {
        var read = await settings.GetAsync(context.User, Section, cancellationToken);
        if (read.Value?.Details.FirstOrDefault(section => section.Key == Section) is not { CanSave: true } section)
        {
            return (null, Components.Common.ShipText.Describe(read.ErrorCode, read.ErrorMessage));
        }

        if (Value(section, "Issuer") is not { ValueKind: JsonValueKind.String } value || value.GetString() is not { Length: > 0 } issuer)
        {
            return (null, "Set the Issuer above and save it first. The app needs it.");
        }

        var list = Clients(section).ToList();
        if (list.Any(client => string.Equals(Text(client, "ClientId"), clientId, StringComparison.OrdinalIgnoreCase)))
        {
            return (null, $"An app with the client ID {clientId} is already in the list.");
        }

        JsonArray apps = [.. list.Select(client => JsonNode.Parse(client.GetRawText())), preset.Client(appAddress, clientId, groups)];
        var saved = await settings.UpdateAsync(
            context.User, Section, section.Version, JsonSerializer.SerializeToElement(new JsonObject { ["Clients"] = apps }), [], cancellationToken, keepWritten: ["Clients"]);
        if (saved.Value is not { } result)
        {
            return (null, Components.Common.ShipText.Describe(saved.ErrorCode, saved.ErrorMessage));
        }

        if (!result.Saved)
        {
            return (null, string.Join(" ", result.Errors.Select(error => error.Message).Distinct(StringComparer.Ordinal)));
        }

        var made = await broker.CallAsync<OidcClientSecretResult>(
            OidcOperations.NewClientSecret, new OidcClientSecretRequest(ShipClaims.ToSessionRequest(context.User, address), clientId), cancellationToken);
        return made.Value is { } secret
            ? (preset.Settings(issuer, clientId, secret.Secret, appAddress), null)
            : (null, $"{preset.Name} was added, but its secret couldn't be made: {Components.Common.ShipText.Describe(made.ErrorCode, made.ErrorMessage)} Close this, reload, and use New secret for {clientId}.");
    }

    private static JsonElement? Value(SettingsSection section, string key) =>
        section.Fields.FirstOrDefault(field => string.Equals(field.Key, key, StringComparison.OrdinalIgnoreCase))?.Value;

    private static JsonElement[] Clients(SettingsSection section) =>
        Value(section, "Clients") is { ValueKind: JsonValueKind.Array } clients ? [.. clients.EnumerateArray()] : [];

    private static string? Text(JsonElement item, string key) =>
        item.ValueKind == JsonValueKind.Object &&
        item.EnumerateObject().FirstOrDefault(property => string.Equals(property.Name, key, StringComparison.OrdinalIgnoreCase)).Value is
            { ValueKind: JsonValueKind.String } value && value.GetString() is { Length: > 0 } text
            ? text
            : null;
}
