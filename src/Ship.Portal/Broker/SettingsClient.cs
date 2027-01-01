using System.Security.Claims;
using System.Text.Json;
using Ship.Channel;
using Ship.Portal.Auth;

namespace Ship.Portal.Broker;

/// <summary>Calls for the Settings area. The broker checks admin rights (and a recent sign-in for changes) on every call.</summary>
internal sealed class SettingsClient(BrokerClient broker, ClientAddress address)
{
    // Actions such as a test email wait for a mail server, which may take its full 30 second timeout and more.
    private static readonly TimeSpan ActionTimeout = TimeSpan.FromSeconds(90);

    public Task<BrokerResult<SettingsOverview>> GetAsync(ClaimsPrincipal user, string? section, CancellationToken cancellationToken) =>
        broker.CallAsync<SettingsOverview>(SettingsOperations.Get, new SettingsGetRequest(ShipClaims.ToSessionRequest(user, address), section), cancellationToken);

    /// <summary>Every section, for the settings file; the broker records the download.</summary>
    public Task<BrokerResult<SettingsOverview>> ExportAsync(ClaimsPrincipal user, CancellationToken cancellationToken) =>
        broker.CallAsync<SettingsOverview>(SettingsOperations.Get, new SettingsGetRequest(ShipClaims.ToSessionRequest(user, address), null, Export: true), cancellationToken);

    /// <param name="imported">From a file: the broker keeps any stronger "Confirm it's you" choice already here.</param>
    /// <param name="keepWritten">Settings to write even at their default; given at all, it keeps the section in policy.json (the setup wizard's choices).</param>
    public Task<BrokerResult<SettingsUpdateResult>> UpdateAsync(
        ClaimsPrincipal user, string section, string version, JsonElement values, IReadOnlyList<SettingSecretChange> secrets, CancellationToken cancellationToken,
        IReadOnlyList<string>? keepWritten = null, bool imported = false) =>
        broker.CallAsync<SettingsUpdateResult>(
            SettingsOperations.Update,
            new SettingsUpdateRequest(ShipClaims.ToSessionRequest(user, address), section, version, values, secrets.Count == 0 ? null : secrets, keepWritten) { Imported = imported },
            cancellationToken);

    /// <summary>A paired host's tab follows its welcome's, only while it's the default (<see cref="DockOperations.AdoptTab"/>).</summary>
    public Task<BrokerResult<SettingsUpdateResult>> AdoptDockTabAsync(ClaimsPrincipal user, string origin, string tab, CancellationToken cancellationToken) =>
        broker.CallAsync<SettingsUpdateResult>(
            DockOperations.AdoptTab, new DockAdoptTabRequest(ShipClaims.ToSessionRequest(user, address), origin, tab), cancellationToken);

    public Task<BrokerResult<SettingsUpdateResult>> ResetAsync(ClaimsPrincipal user, string section, string version, CancellationToken cancellationToken) =>
        broker.CallAsync<SettingsUpdateResult>(
            SettingsOperations.Reset, new SettingsResetRequest(ShipClaims.ToSessionRequest(user, address), section, version), cancellationToken);
    public Task<BrokerResult<SettingsActionResult>> RunActionAsync(ClaimsPrincipal user, string section, string action, string? input, CancellationToken cancellationToken) =>
        broker.CallAsync<SettingsActionResult>(
            SettingsOperations.RunAction, new SettingsActionRequest(ShipClaims.ToSessionRequest(user, address), section, action, input), cancellationToken, ActionTimeout);

    public Task<BrokerResult<SettingsDirectorySearchResult>> SearchDirectoryAsync(
        ClaimsPrincipal user, SettingsDirectoryKind kind, string? query, CancellationToken cancellationToken) =>
        broker.CallAsync<SettingsDirectorySearchResult>(
            SettingsOperations.SearchDirectory, new SettingsDirectorySearchRequest(ShipClaims.ToSessionRequest(user, address), kind, query), cancellationToken);
}
