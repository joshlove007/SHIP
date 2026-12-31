using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Oidc;

/// <summary>
/// <see cref="OidcOperations.GetKeys"/>: the issuer and the public signing keys, for the portal's discovery document and JWKS.
/// Anonymous, since all of it is public. Makes the first key the first time it's asked once the issuer is set, never before.
/// </summary>
public sealed class OidcKeysOperation(IOidcKeyStore store, IOptionsMonitor<OidcClientsPolicy> policy, OidcKeyRing keys) : IBrokerOperation
{
    public string Name => OidcOperations.GetKeys;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (OidcProvider.Refusal(request, store, policy, out var settings) is { } refused)
        {
            return Task.FromResult(refused);
        }

        try
        {
            return Task.FromResult(BrokerResponse.Ok(request.Id, new OidcKeySet(settings!.Issuer!, keys.Keys())));
        }
        catch (OidcKeyException ex)
        {
            return Task.FromResult(BrokerResponse.Fail(request.Id, ex.ErrorCode, ex.Message));
        }
    }
}

/// <summary>
/// <see cref="OidcOperations.PrepareNextKey"/> and <see cref="OidcOperations.SwitchKey"/>: the two steps of a key rotation,
/// for an admin with a recent sign-in (like any settings change). They hold the directory write lock like a settings save, so
/// the admin can't lose their rights between being checked and the key changing.
/// </summary>
public sealed partial class OidcKeyChangeOperation(
    string name, IOidcKeyStore store, IOptionsMonitor<OidcClientsPolicy> policy, OidcKeyRing keys, AdminGate gate, ILogger<OidcKeyChangeOperation> logger) : IBrokerOperation, IDirectoryWriteOperation
{
    public string Name => name;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<OidcAdminRequest>(request, out var input))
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
            LogRefused(logger, account, name, "the sign-in isn't recent enough");
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, "This needs a recent sign-in. Sign in again to continue.");
        }

        if (OidcProvider.Refusal(request, store, policy, out _) is { } refused)
        {
            LogRefused(logger, account, name, (refused.ErrorMessage ?? refused.ErrorCode ?? "the provider is off").TrimEnd('.'));
            return refused;
        }

        try
        {
            var key = name == OidcOperations.SwitchKey ? keys.Switch(account) : keys.PrepareNext(account);
            return BrokerResponse.Ok(request.Id, new OidcKeyChangeResult(key, name == OidcOperations.SwitchKey
                ? $"SHIP now signs with the key {key.Kid}. The old key stays published while tokens it signed can still be used."
                : $"The next key {key.Kid} is published. Pin it in apps that pin keys; Switch now is possible from {key.SwitchableAt:yyyy-MM-dd HH:mm} UTC."));
        }
        catch (OidcKeyException ex)
        {
            LogRefused(logger, account, name, ex.Message.TrimEnd('.'));
            return BrokerResponse.Fail(request.Id, ex.ErrorCode, ex.Message);
        }
    }

    [LoggerMessage(EventId = 8407, Level = LogLevel.Warning, Message = "{Admin} couldn't change the OpenID Connect signing key ({Operation}): {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string operation, string reason);
}

/// <summary>Shared checks for the provider's operations.</summary>
internal static class OidcProvider
{
    /// <summary>
    /// The answer refusing <paramref name="request"/> when there's no provider here: direct LDAP mode, no issuer, or settings
    /// that can't be used. Null when it may go on, with the settings it should use.
    /// </summary>
    public static BrokerResponse? Refusal(BrokerRequest request, IOidcKeyStore store, IOptionsMonitor<OidcClientsPolicy> policy, out OidcClientsPolicy? settings)
    {
        settings = null;
        if (!store.IsAvailable)
        {
            return BrokerResponse.Fail(request.Id, OidcErrorCodes.Unavailable, OidcClientsCheck.DirectLdapMessage);
        }

        settings = policy.CurrentOrNull();
        return settings switch
        {
            null => BrokerResponse.Fail(request.Id, OidcErrorCodes.NotConfigured, $"The {OidcClientsPolicy.SectionName} settings can't be used. The broker's event log says why."),
            { Issuer: null } => BrokerResponse.Fail(request.Id, OidcErrorCodes.NotConfigured, "Sign-in for apps is off: no issuer is set in Settings, Apps."),
            _ => null,
        };
    }
}
