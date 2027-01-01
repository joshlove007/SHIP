using System.Text.Json;
using System.Text.Json.Nodes;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;
using Ship.Channel;
using Ship.Core.Dock;

namespace Ship.Broker.Core.Dock;

/// <summary>
/// <see cref="DockOperations.AdoptTab"/>: sets one paired host's tab to the one its welcome gave, only while it's the
/// default. It can change nothing else (the hosts are read here, not sent), so unlike a Dock settings save it needs no new
/// step-up; it still needs an admin, as the portal only adopts while one uses SHIP there.
/// </summary>
public sealed class DockAdoptTabOperation(AdminGate gate, SettingsService settings) : IBrokerOperation
{
    private const int Attempts = 3;
    private const string HostsKey = nameof(DockPolicy.Hosts);

    public string Name => DockOperations.AdoptTab;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<DockAdoptTabRequest>(request, out var input) || input.Session is null ||
            string.IsNullOrWhiteSpace(input.Origin) || input.Origin.Length > 512 || !DockTab.IsValid(input.Tab) || input.Tab == DockTab.Default)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        for (var attempt = 0; attempt < Attempts; attempt++)
        {
            if (settings.Describe(DockPolicy.SectionName, null) is not { Details: [var section, ..] })
            {
                return BrokerResponse.Fail(request.Id, SettingsErrorCodes.UnknownSection, "This broker doesn't have that settings section.");
            }

            var hosts = section.Fields.FirstOrDefault(field => string.Equals(field.Key, HostsKey, StringComparison.OrdinalIgnoreCase))?.Value is
                { ValueKind: JsonValueKind.Array } value
                ? value.EnumerateArray().Select(item => JsonNode.Parse(item.GetRawText()) as JsonObject).OfType<JsonObject>().ToList()
                : [];
            if (hosts.FirstOrDefault(host => Text(host, "Origin") is { } origin && string.Equals(origin, input.Origin, StringComparison.OrdinalIgnoreCase)) is not { } host ||
                (Text(host, "Tab") ?? DockTab.Default) != DockTab.Default)
            {
                // Not paired, or the admin chose a tab: nothing to adopt.
                return BrokerResponse.Ok(request.Id, new SettingsUpdateResult(null, []));
            }

            host[host.FirstOrDefault(pair => string.Equals(pair.Key, "Tab", StringComparison.OrdinalIgnoreCase)).Key ?? "Tab"] = input.Tab;
            var values = JsonSerializer.SerializeToElement(new JsonObject { [HostsKey] = new JsonArray([.. hosts]) });
            // Only the tab changed, so this save is allowed what a Dock save would otherwise ask for.
            var saved = await settings.UpdateAsync(
                request, admin, new SettingsUpdateRequest(input.Session, DockPolicy.SectionName, section.Version, values, null, [HostsKey]),
                freshSignIn: true, newStepUp: static () => true, cancellationToken);
            if (saved.ErrorCode != SettingsErrorCodes.Conflict)
            {
                return saved;
            }
        }

        return BrokerResponse.Fail(request.Id, SettingsErrorCodes.Conflict, "The paired portals kept changing. Try again.");
    }

    private static string? Text(JsonObject host, string name) =>
        host.FirstOrDefault(pair => string.Equals(pair.Key, name, StringComparison.OrdinalIgnoreCase)).Value is JsonValue value &&
        value.TryGetValue<string>(out var text) ? text : null;
}
