using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Console;
using Ship.Broker.Core;
using Ship.Broker.Core.Backup;
using Ship.Broker.Core.Observability;
using Ship.Broker.Core.Settings;
using Ship.Broker.Linux.Pairing;
using Ship.Channel;
using Ship.Ldap;
using Ship.Ldap.History;

namespace Ship.Broker.Linux;

/// <summary>
/// The generic host the broker runs in: a container's main process or a systemd service (<c>Type=notify</c>), logging to stdout
/// with SHIP's event IDs. It replaces the Windows service host and the Application log.
/// </summary>
internal static partial class BrokerHost
{
    /// <summary>Runs the broker until it's told to stop. Returns 1 when it can't start (and says why in the log).</summary>
    public static async Task<int> RunAsync(string[] args, CancellationToken cancellationToken)
    {
        var folder = BrokerFolder.FromEnvironment();
        var builder = Host.CreateApplicationBuilder(args);
        ConfigureLogging(builder.Logging);
        using var early = LoggerFactory.Create(ConfigureLogging);
        var logger = early.CreateLogger("Ship.Broker.Linux.BrokerHost");
        try
        {
            folder.Ensure();
        }
        catch (InvalidOperationException ex)
        {
            LogFolderUnusable(logger, ex.Message);
            return 1;
        }

        using var running = HoldRunningLock(folder, logger);
        var read = LdapSettingsReader.Read(folder, builder.Configuration);
        if (read.Settings is not { } ldap)
        {
            LogSettingsUnusable(logger, read.Problem ?? $"No directory is set up yet. Put its settings in {folder.LdapSettingsPath} or in Ship__Ldap__* environment variables.");
            return 1;
        }

        var password = BindPasswordFile.FromEnvironment();
        if (password.Problem() is { } passwordProblem)
        {
            LogPasswordUnreadable(logger, passwordProblem);
        }

        using var policyFile = BrokerPolicyFile.For(folder);
        AddBroker(builder, folder, ldap, password, policyFile);
        LogStarted(logger, BrokerInfo.Version, ldap.Flavor, ldap.Server, ldap.EffectivePort, ldap.Security, ldap.BindDn, password.Path);
        using var host = builder.Build();
        await host.RunAsync(cancellationToken);
        return 0;
    }

    /// <summary>Everything the broker runs: the core over LDAP, the channel to the portal and the background work. Tests add a fake directory first.</summary>
    internal static void AddBroker(HostApplicationBuilder builder, BrokerFolder folder, LdapConnectionSettings ldap, BindPasswordFile password, BrokerPolicyFile policyFile)
    {
        var services = builder.Services;
        // Under systemd the broker tells it when it's ready and when it's stopping (does nothing anywhere else).
        services.AddSystemd();
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton<ReplayGuard>();
        var policy = new BrokerPolicyDocument(policyFile);
        services.AddSingleton(new BrokerStartup(policy.Problem));
        services.AddSingleton(BrokerInfo.CreateHello(ldap.Server, ldap.DnsDomain, ldap.Flavor == DirectoryFlavor.OpenLdap));
        services.AddLinuxBroker(folder, ldap, password, policy);
        services.AddSingleton<BrokerChannelClient>();
        services.AddHostedService<ActivityLogCheck>();
        services.AddHostedService<BrokerService>();
        services.AddHostedService<NotificationService>();
        services.AddHostedService<CleanupService>();
        services.AddHostedService<FamilyService>();
        services.AddHostedService<AuditForwardingService>();
        services.AddHostedService<BackupService>();
        // The same events can go to a syslog server too (AuditForwarding in policy.json); the provider only queues them.
        builder.Logging.Services.AddSingleton<ILoggerProvider>(ObservabilityServices.LoggerProvider);
        builder.Logging.AddFilter<AuditForwardingLoggerProvider>("Ship", LogLevel.Information);
        // And to the activity log file the console's Activity page reads.
        builder.Logging.Services.AddSingleton<ILoggerProvider>(provider =>
            new FileAuditLogLoggerProvider(provider.GetRequiredService<FileAuditLog>(), provider.GetRequiredService<TimeProvider>()));
        builder.Logging.AddFilter<FileAuditLogLoggerProvider>("Ship", LogLevel.Information);
    }

    // Tells ship-broker restore that the folder is in use. The broker runs without it too.
    private static FileStream? HoldRunningLock(BrokerFolder folder, ILogger logger)
    {
        try
        {
            return BackupRestore.Lock(folder.Path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogNoRunningLock(logger, folder.Path, ex.Message);
            return null;
        }
    }

    [LoggerMessage(EventId = 7903, Level = LogLevel.Warning, Message = "Another process holds {Folder}: is a second broker or a restore running on it? {Reason}")]
    private static partial void LogNoRunningLock(ILogger logger, string folder, string reason);

    internal static void ConfigureLogging(ILoggingBuilder logging)
    {
        logging.ClearProviders();
        logging.AddConsole();
        logging.AddConsoleFormatter<ShipConsoleFormatter, ConsoleFormatterOptions>();
        // After every Configure: AddSystemd (added later, with the services) picks the built-in "systemd" formatter under
        // systemd, which would otherwise replace SHIP's and lose the event IDs.
        logging.Services.PostConfigure<ConsoleLoggerOptions>(options => options.FormatterName = ShipConsoleFormatter.FormatterName);
        // Sign-ins and refusals are an audit trail: SHIP's information-level events always reach stdout; the framework's chatter doesn't.
        logging.SetMinimumLevel(LogLevel.Warning);
        logging.AddFilter("Ship", LogLevel.Information);
    }

    [LoggerMessage(EventId = 3001, Level = LogLevel.Error, Message = "The data folder can't be used: {Reason}")]
    private static partial void LogFolderUnusable(ILogger logger, string reason);

    [LoggerMessage(EventId = 3202, Level = LogLevel.Error, Message = "The broker can't start: the directory settings can't be used: {Problem}")]
    private static partial void LogSettingsUnusable(ILogger logger, string problem);

    [LoggerMessage(EventId = 3208, Level = LogLevel.Error, Message = "The service account's password can't be read, so nothing works until it can: {Problem}")]
    private static partial void LogPasswordUnreadable(ILogger logger, string problem);

    [LoggerMessage(EventId = 3220, Level = LogLevel.Information, Message = "The Linux broker {Version} started: {Flavor} at {Server}:{Port} over {Security}, as {BindDn}, with the password from {PasswordFile}.")]
    private static partial void LogStarted(ILogger logger, string version, DirectoryFlavor flavor, string server, int port, LdapSecurity security, string bindDn, string passwordFile);
}
