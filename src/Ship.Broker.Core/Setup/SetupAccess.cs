using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Setup;

/// <summary>
/// What every setup operation checks: the caller, whether policy.json names an admin group yet, and whether the caller is a
/// domain administrator (their own token on the DC, never anything the portal says). Anything that can't be told refuses.
/// </summary>
public sealed partial class SetupAccess(ISetupDirectory directory, Recovery.IRecoveryDirectory groups, SettingsService settings, IOptionsMonitor<AdminPolicy> admin, ILogger<SetupAccess> logger)
{
    public ISetupDirectory Directory => directory;

    public SettingsService Settings => settings;

    /// <summary>The Admin section as it applies now, or null when it can't be used (then setup refuses).</summary>
    public AdminPolicy? AdminPolicy => admin.CurrentOrNull();

    /// <summary>Whether <paramref name="policy"/>'s <see cref="Admin.AdminPolicy.AllowedNetworks"/> leave out the request's address, as the console's gate decides.</summary>
    public static bool IsOutsideNetworks(AdminPolicy policy, SessionRequest session)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(session);
        return policy.AllowedNetworks.Count > 0 && (session.NoTrustedProxies || !policy.AllowsAddress(session.ClientAddress));
    }

    /// <summary>The caller's standing as a domain administrator; null (logged) when the directory couldn't be asked.</summary>
    public async Task<SetupCallerCheck?> CheckCallerAsync(DirectoryAccount account, string? group, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        try
        {
            return await directory.CheckCallerAsync(account, group, cancellationToken);
        }
#pragma warning disable CA1031 // Whatever went wrong, the caller can't be shown to be a domain administrator, so setup refuses.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogCheckFailed(logger, ex, account.SamAccountName, group ?? "(none)");
            return null;
        }
    }

    /// <summary>
    /// The name of the Domain Admins group of <paramref name="account"/>'s domain, to suggest as the first admin group; null
    /// when it can't be told. Only a suggestion: claiming still checks whatever group is chosen.
    /// </summary>
    public async Task<string?> DomainAdminsGroupAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        try
        {
            return await directory.DomainAdminsGroupAsync(account, cancellationToken);
        }
#pragma warning disable CA1031 // Without it the page suggests the English name, and the claim checks whatever is chosen.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            return null;
        }
    }

    /// <summary>The group's SID, "" when there's no such group, or null (logged) when the directory couldn't be asked.</summary>
    public async Task<string?> GroupSidAsync(DirectoryAccount account, string group, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        try
        {
            return await groups.FindGroupSidAsync(group, cancellationToken) ?? string.Empty;
        }
#pragma warning disable CA1031 // Whatever went wrong, the group can't be shown to be a narrow one, so setup refuses.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogCheckFailed(logger, ex, account.SamAccountName, group);
            return null;
        }
    }

    /// <summary>The address for the log: only what parses as an address, never other text the request carried.</summary>
    public static string Describe(string? address) => AdminNetworks.ParseAddress(address)?.ToString() ?? "an unknown address";

    [LoggerMessage(EventId = 3402, Level = LogLevel.Error, Message = "Setup couldn't check whether {Account} is a domain administrator (group {Group}), so it refused.")]
    private static partial void LogCheckFailed(ILogger logger, Exception exception, string account, string group);
}
