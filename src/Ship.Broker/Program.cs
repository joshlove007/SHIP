using Microsoft.Extensions.Logging.EventLog;
using Ship.Broker;
using Ship.Broker.Core;
using Ship.Broker.Core.Backup;
using Ship.Broker.Core.Observability;
using Ship.Broker.Core.Settings;
using Ship.Broker.Core.Updates;
using Ship.Channel;

switch (args)
{
    case ["enroll", var token]:
        return await EnrollCommand.RunAsync(token);
    case ["mail", "set-password"]:
        return await MailCommand.SetPasswordAsync();
    case ["mail", "test", var address]:
        return await MailCommand.TestAsync(address);
    case ["import-pwm", var file, "--dry-run"]:
        return await ImportPwmCommand.RunAsync(file, dryRun: true);
    case ["import-pwm", "--dry-run", var file]:
        return await ImportPwmCommand.RunAsync(file, dryRun: true);
    case ["import-pwm", var file]:
        return await ImportPwmCommand.RunAsync(file, dryRun: false);
    case ["sessions", "rotate-key"]:
        return await SessionsCommand.RotateKeyAsync();
    case ["restore", var backup, var key]:
        return RestoreCommand.Run(backup, key, confirmed: false);
    case ["restore", var backup, var key, "--yes"]:
        return RestoreCommand.Run(backup, key, confirmed: true);
    case ["apply-update"]:
        return await ApplyUpdateCommand.RunAsync();
    case ["enroll" or "mail" or "import-pwm" or "sessions" or "restore", ..] or ["help" or "--help" or "-h" or "/?", ..]:
        Console.WriteLine("Usage:");
        Console.WriteLine("  ship-broker enroll <token>        Pair with a SHIP portal (copy the command from its setup page)");
        Console.WriteLine("  ship-broker mail set-password     Store the SMTP password (encrypted, readable only by SYSTEM and Administrators)");
        Console.WriteLine("  ship-broker mail test <address>   Send a test message with the Mail settings from policy.json");
        Console.WriteLine("  ship-broker import-pwm <file> --dry-run");
        Console.WriteLine("                                    Show what a PwmConfiguration.xml would change (import it in Settings)");
        Console.WriteLine("  ship-broker sessions rotate-key   Make a new session key; sessions signed before keep working until they expire");
        Console.WriteLine("                                    (running it twice signs everyone out)");
        Console.WriteLine("  ship-broker restore <backup> <private key> [--yes]");
        Console.WriteLine("                                    Put an encrypted backup back (stop the service first)");
        Console.WriteLine("  ship-broker                       Run the broker (normally started as the 'SHIP Broker' Windows service)");
        return args is ["enroll" or "mail" or "import-pwm" or "sessions" or "restore", ..] ? 1 : 0;
}

EventLogSource.EnsureRegistered();
var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "SHIP Broker");
// Sign-ins and refusals are an audit trail: send SHIP's information-level events to the Application log too.
builder.Services.Configure<EventLogSettings>(settings => settings.SourceName = EventLogSource.Name);
builder.Logging.AddFilter<EventLogLoggerProvider>("Ship", LogLevel.Information);
// The same events can go to a syslog server too (AuditForwarding in policy.json); the provider only queues them.
builder.Logging.Services.AddSingleton<ILoggerProvider>(ObservabilityServices.LoggerProvider);
builder.Logging.AddFilter<AuditForwardingLoggerProvider>("Ship", LogLevel.Information);

// Lock the settings folder down before reading anything from it (the service runs as LocalSystem), then load the broker
// policy (registration OU, admin group, mail, ...) that lives there next to broker.json. A file that can't be read makes
// every feature refuse (never the defaults) rather than stopping the service; BrokerService reports both. Settings saves changes to the file,
// and edits made by hand apply as soon as the file is saved (a bad edit keeps the last good settings).
var discardedUntrusted = BrokerDataDirectory.Ensure();
// Tells ship-broker restore that the folder is in use. The broker runs without it too.
using var running = TryHoldRunningLock();
using var policyFile = new PolicyFile();
var policy = new BrokerPolicyDocument(policyFile);
builder.Services.AddSingleton(new BrokerStartup(discardedUntrusted, policy.Problem));
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<ReplayGuard>();
builder.Services.AddActiveDirectory();
builder.Services.AddBrokerSecrets();
builder.Services.AddSavedQueryFile();
builder.Services.AddEventLogAudit();
builder.Services.AddReminderStateFile();
builder.Services.AddOffboardStateFile();
builder.Services.AddInviteStateFile();
builder.Services.AddCleanupStateFile();
builder.Services.AddPersonKindFile();
builder.Services.AddFamilyStateFile();
builder.Services.AddSmtpMail();
builder.Services.AddShipBrokerCore(policy);
builder.Services.AddSingleton<IBackupSource, WindowsBackupFolder>();
builder.Services.AddBackups(policy.Configuration);
builder.Services.AddSingleton<IUpdateInstaller, WindowsUpdateInstaller>();
builder.Services.AddSingleton<IUpdateStateStore>(new UpdateStateFile(WindowsUpdateFolders.StateFile));
builder.Services.AddSingleton(new ConnectedFile(WindowsUpdateFolders.ConnectedFile));
builder.Services.AddBrokerUpdates(policy.Configuration);
builder.Services.AddSingleton<BrokerChannelClient>();
builder.Services.AddHostedService<BrokerService>();
builder.Services.AddHostedService<NotificationService>();
builder.Services.AddHostedService<CleanupService>();
builder.Services.AddHostedService<FamilyService>();
builder.Services.AddHostedService<AuditForwardingService>();
builder.Services.AddHostedService<BackupService>();
builder.Services.AddHostedService<UpdateCheckService>();

await builder.Build().RunAsync();
return 0;

static FileStream? TryHoldRunningLock()
{
    try
    {
        var held = BackupRestore.Lock(BrokerDataDirectory.Path);
        BrokerDataDirectory.Protect(Path.Combine(BrokerDataDirectory.Path, BackupRestore.RunningLockName));
        return held;
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
    {
        return null;
    }
}
