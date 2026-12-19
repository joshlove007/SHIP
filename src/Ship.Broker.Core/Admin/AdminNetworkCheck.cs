using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// Keeps admins from locking themselves out with <see cref="AdminPolicy.AllowedNetworks"/>: a list that doesn't include the
/// address the admin saving it is using now (as the portal reported it) is refused, as is any list when the portal didn't
/// report an address it's sure of, and any list at all while the portal has no explicit trusted proxies (then it can't vouch
/// for anyone's address). Recorded as event 7601.
/// </summary>
public sealed partial class AdminNetworkCheck(ILogger<AdminNetworkCheck> logger) : ISettingsCheck
{
    public Task<IReadOnlyList<SettingFieldError>> CheckAsync(SettingsChange change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);
        if (change.Policy is not AdminPolicy policy || policy.AllowedNetworks.Count == 0)
        {
            return Task.FromResult<IReadOnlyList<SettingFieldError>>([]);
        }

        if (change.Admin.NoTrustedProxies)
        {
            LogLockout(logger, change.Admin.Account.SamAccountName, "the portal has no explicit Ship__Hosting__TrustedProxyNetworks");
            return Task.FromResult<IReadOnlyList<SettingFieldError>>([new SettingFieldError(nameof(AdminPolicy.AllowedNetworks),
                "Set Ship__Hosting__TrustedProxyNetworks to your reverse proxy's exact address first (and restart the container). Without it SHIP can't trust any address a browser comes from, so these networks would lock everyone out.")]);
        }

        if (policy.AllowsAddress(change.Admin.ClientAddress))
        {
            return Task.FromResult<IReadOnlyList<SettingFieldError>>([]);
        }

        var address = change.Admin.ClientAddress;
        LogLockout(logger, change.Admin.Account.SamAccountName, address is null ? "the portal couldn't vouch for the admin's address" : $"it leaves out {address}");
        return Task.FromResult<IReadOnlyList<SettingFieldError>>([new SettingFieldError(nameof(AdminPolicy.AllowedNetworks),
            address is null
                ? "SHIP can't tell which address you're using now, so it can't check this list keeps you in. Leave it empty, or save it from a browser whose address SHIP can see (check the reverse proxy's X-Forwarded-For and TrustedProxyNetworks)."
                : $"You're using {address} now, which isn't in these networks, so saving them would lock you out of Settings. Add a range that includes it.")]);
    }

    [LoggerMessage(EventId = 7601, Level = LogLevel.Warning, Message = "Settings refused Admin:AllowedNetworks for {Account}: {Reason}.")]
    private static partial void LogLockout(ILogger logger, string account, string reason);
}
