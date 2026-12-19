using System.Text.Json.Nodes;
using Ship.Ldap;
using Ship.Ldap.Client;
using Ship.Portal.Broker;

namespace Ship.Portal.DirectLdap;

/// <summary>
/// The setup page's direct LDAP choice: test settings, then save them and start serving with them. Only while setup is
/// open, which means only someone holding the setup code from the container log gets here.
/// </summary>
internal sealed partial class DirectLdapSetupService(
    LdapModeStore store,
    DirectLdapHost host,
    SetupCodeService setup,
    EnrollmentService enrollment,
    Ship.Portal.RemoteInstall.RemoteInstaller remoteInstall,
    DirectLdapOptions options,
    ILoggerFactory loggers,
    ILogger<DirectLdapSetupService> logger)
{
    private int _busy;

    /// <summary>Where the service account's password is read from. It can only be changed in the container's environment.</summary>
    public BindPasswordFile PasswordFile => options.PasswordFile;

    /// <summary>Why direct LDAP can't be set up with the current setup code, or null when it can.</summary>
    public string? Refusal => setup.CodeShownInWebsite
        ? "This setup code was shown on the website when the broker was unpaired. To use direct LDAP, restart the container and enter the new setup code from its log, so only whoever runs the container decides where the service account's password goes."
        : null;

    /// <param name="unlockedWith">Which setup code unlocked the page (<see cref="SetupCodeService.Unlock"/>); a newer code refuses it.</param>
    public Task<LdapConnectionTestResult> TestAsync(LdapConnectionSettings settings, string? adminGroup, long? unlockedWith, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (setup.LockedReason(unlockedWith) is { } locked)
        {
            return Task.FromResult(LdapConnectionTestResult.Failed(locked));
        }

        if (Refusal is { } refusal)
        {
            return Task.FromResult(LdapConnectionTestResult.Failed(refusal));
        }

        if (SetupCodeService.IsHomeNetworkUnlock(unlockedWith))
        {
            return Task.FromResult(LdapConnectionTestResult.Failed(HomeNetworkRefusal));
        }

        var connector = options.Connector is { } make
            ? make(settings, PasswordFile)
            : new NovellLdapConnector(settings, PasswordFile, loggers.CreateLogger<NovellLdapConnector>());
        return LdapConnectionTest.RunAsync(settings, connector, PasswordFile, Clean(adminGroup), cancellationToken);
    }

    /// <summary>
    /// Tests the settings, and when they work saves them to ldap.json, writes the admin group into a new policy.json, and
    /// switches the portal to direct LDAP. Setup closes as a result.
    /// </summary>
    public async Task<LdapConnectionTestResult> UseAsync(
        LdapConnectionSettings settings, string? adminGroup, string client, long? unlockedWith, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (store.FromEnvironment)
        {
            return LdapConnectionTestResult.Failed("Setup is closed.");
        }

        if (setup.LockedReason(unlockedWith) is { } locked)
        {
            return LdapConnectionTestResult.Failed(locked);
        }

        if (Interlocked.Exchange(ref _busy, 1) == 1)
        {
            return LdapConnectionTestResult.Failed("Setup is already connecting. Wait a moment and try again.");
        }

        try
        {
            return await UseOnceAsync(settings, adminGroup, client, unlockedWith, cancellationToken);
        }
        finally
        {
            Volatile.Write(ref _busy, 0);
        }
    }

    private async Task<LdapConnectionTestResult> UseOnceAsync(
        LdapConnectionSettings settings, string? adminGroup, string client, long? unlockedWith, CancellationToken cancellationToken)
    {
        if (remoteInstall.Current is { IsFinished: false })
        {
            return LdapConnectionTestResult.Failed(InstallRunning);
        }

        // From here no broker can pair, with a command made earlier in setup or one made while the test below runs; a
        // broker that paired just before is caught by the setup check after the test.
        enrollment.Block();
        try
        {
            // An install of the broker for you that started just before the block can't pair any more; say why.
            if (remoteInstall.Current is { IsFinished: false })
            {
                enrollment.Unblock();
                return LdapConnectionTestResult.Failed(InstallRunning);
            }

            var result = await TestAsync(settings, adminGroup, unlockedWith, cancellationToken);
            if (!result.Succeeded)
            {
                enrollment.Unblock();
                LogTestFailed(logger, settings.Server, client, result.Problem ?? "unknown");
                return result;
            }

            if (setup.LockedReason(unlockedWith) is { } locked)
            {
                enrollment.Unblock();
                return LdapConnectionTestResult.Failed(locked);
            }

            if (Clean(adminGroup) is { } group)
            {
                var policy = PortalPolicyFile.In(options.DataPath);
                if (policy.Read() is null)
                {
                    // Settings opens to members of this group, so the rest can be set up from the website.
                    policy.Write(new JsonObject { ["Admin"] = new JsonObject { ["Group"] = group } }.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
                }
            }

            store.Save(settings);
            host.Activate(settings);
            LogTurnedOn(logger, settings.Flavor, settings.Server, client);
        }
        catch
        {
            enrollment.Unblock();
            throw;
        }
        return LdapConnectionTestResult.Ok;
    }

    /// <summary>
    /// Stops using direct LDAP after the caller confirmed with the in-process broker that an admin with a recent sign-in
    /// asked, and opens setup again. The new setup code only goes to the container log: the service account's password
    /// file is still there, and whoever holds the code could point setup at a server of their own and receive it, so the
    /// code has to stay with whoever runs the container rather than go to an admin of the website.
    /// </summary>
    public void Stop(string admin)
    {
        store.Forget();
        host.Deactivate();
        enrollment.Unblock();
        LogTurnedOff(logger, admin);
        setup.ReopenInLogOnly();
    }

    /// <summary>Why a page opened without the code (from the home network) can't set up direct LDAP.</summary>
    public const string HomeNetworkRefusal =
        "Direct LDAP sends the service account's password to the server entered here, so it needs the setup code from the container log (docker logs ship), even on your home network. Enter it above to choose direct LDAP.";

    private const string InstallRunning =
        "SHIP is installing the broker on a domain controller for you right now. Wait for it to finish, or cancel it, before choosing direct LDAP.";

    private static string? Clean(string? group) => string.IsNullOrWhiteSpace(group) ? null : group.Trim();

    [LoggerMessage(EventId = 3209, Level = LogLevel.Information, Message = "Direct LDAP mode was turned on from the setup page ({Flavor} at {Server}), from {Client}.")]
    private static partial void LogTurnedOn(ILogger logger, DirectoryFlavor flavor, string server, string client);

    [LoggerMessage(EventId = 3210, Level = LogLevel.Information, Message = "Direct LDAP mode was turned off in Settings by {Admin}; setup is open again.")]
    private static partial void LogTurnedOff(ILogger logger, string admin);

    [LoggerMessage(EventId = 3211, Level = LogLevel.Warning, Message = "A direct LDAP connection test to {Server} from the setup page ({Client}) failed: {Problem}")]
    private static partial void LogTestFailed(ILogger logger, string server, string client, string problem);
}
