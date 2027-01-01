using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Oidc;

/// <summary>
/// <see cref="OidcOperations.NewClientSecret"/>: makes a new secret for a registered app and saves its hash through Settings
/// (the same checks, conflict handling and event 8001 as any change, plus 8413), for an admin with a recent sign-in. The
/// secret goes back to the portal this once; it's never logged or stored. Like a settings save, it holds the directory write
/// lock, so the admin can't lose their rights between being checked and the save.
/// </summary>
public sealed partial class OidcClientSecretOperation(
    IOidcKeyStore store,
    IOptionsMonitor<OidcClientsPolicy> policy,
    OidcClientSecrets secrets,
    AdminGate gate,
    SettingsService settings,
    ILogger<OidcClientSecretOperation> logger) : IBrokerOperation, IDirectoryWriteOperation
{
    private const int Attempts = 3;

    public string Name => OidcOperations.NewClientSecret;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<OidcClientSecretRequest>(request, out var input) ||
            input.ClientId is not { Length: > 0 and <= OidcClient.MaxClientIdLength } clientId || clientId.Any(char.IsControl))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        var account = admin.Account.SamAccountName;
        if (!gate.HasStrictRecentSignIn(admin, ConfirmGroup.AppSecrets))
        {
            settings.RecordRefusal(admin, OidcClientsPolicy.SectionName, $"new client secret for {clientId}: signed in {admin.Ticket.IssuedAt:u}, longer ago than the policy allows");
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, "This needs a recent sign-in. Sign in again to continue.");
        }

        if (OidcProvider.Refusal(request, store, policy, out _) is { } refused)
        {
            settings.RecordRefusal(admin, OidcClientsPolicy.SectionName, $"new client secret for {clientId}: {refused.ErrorCode}");
            return refused;
        }

        for (var attempt = 0; attempt < Attempts; attempt++)
        {
            var section = settings.Describe(OidcClientsPolicy.SectionName, gate.RecentSignInUntil(admin.Ticket, ConfirmGroup.AppSecrets))?.Details.SingleOrDefault();
            if (section is null || !section.CanSave)
            {
                return BrokerResponse.Fail(request.Id, SettingsErrorCodes.Unreadable, section?.Problem ?? "The Apps settings can't be read.");
            }

            var clients = Clients(section);
            if (clients.FirstOrDefault(client => client[nameof(OidcClient.ClientId)] is JsonValue id && id.TryGetValue<string>(out var text) &&
                                                 string.Equals(text, clientId, StringComparison.Ordinal)) is not { } client)
            {
                settings.RecordRefusal(admin, OidcClientsPolicy.SectionName, $"new client secret for {clientId}: no such app");
                return BrokerResponse.Fail(request.Id, OidcErrorCodes.UnknownClient, "No app has that client ID. Save the app first, then make its secret.");
            }

            string secret, hash;
            try
            {
                (secret, hash) = secrets.Create();
            }
            catch (InvalidOperationException ex)
            {
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Busy, ex.Message);
            }

            client[nameof(OidcClient.ClientSecretHash)] = hash;
            var values = JsonSerializer.SerializeToElement(new JsonObject { [nameof(OidcClientsPolicy.Clients)] = new JsonArray([.. clients]) });
            var saved = await settings.UpdateAsync(
                request, admin, new SettingsUpdateRequest(input.Session, OidcClientsPolicy.SectionName, section.Version, values), freshSignIn: true, newStepUp: static () => false, cancellationToken);
            if (saved.ErrorCode == SettingsErrorCodes.Conflict)
            {
                secrets.Forget(hash);
                continue;
            }

            if (!saved.Success || saved.PayloadAs<SettingsUpdateResult>() is not { } result)
            {
                secrets.Forget(hash);
                return saved;
            }

            if (result.Errors.Count > 0)
            {
                secrets.Forget(hash);
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.InvalidRequest,
                    "Fix the Apps settings first: " + string.Join(" ", result.Errors.Select(error => error.Message).Distinct(StringComparer.Ordinal)));
            }

            LogIssued(logger, account, clientId);
            return BrokerResponse.Ok(request.Id, new OidcClientSecretResult(clientId, secret));
        }

        return BrokerResponse.Fail(request.Id, SettingsErrorCodes.Conflict, "The Apps settings kept changing while the secret was being saved. Reload and try again.");
    }

    // The section's apps as the JSON objects Settings gave, so every setting (and any a newer portal doesn't know) survives.
    private static List<JsonObject> Clients(SettingsSection section) =>
        section.Fields.FirstOrDefault(field => string.Equals(field.Key, nameof(OidcClientsPolicy.Clients), StringComparison.Ordinal))?.Value is { ValueKind: JsonValueKind.Array } value
            ? [.. value.EnumerateArray().Select(item => JsonNode.Parse(item.GetRawText()) as JsonObject).OfType<JsonObject>()]
            : [];

    [LoggerMessage(EventId = 8416, Level = LogLevel.Information, Message = "{Admin} was shown the new client secret for the app {Client}, once. It isn't kept anywhere.")]
    private static partial void LogIssued(ILogger logger, string admin, string client);
}
