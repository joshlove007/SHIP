using System.Reflection;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;
using Ship.Broker.Core;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Observability;
using Ship.Broker.Core.PushChannels;
using Ship.Broker.Core.Questions;
using Ship.Broker.Core.Sessions;
using Ship.Broker.Core.Settings;
using Ship.Channel;
using Ship.Ldap;
using Ship.Ldap.History;
using Ship.Portal.Broker;

namespace Ship.Portal.DirectLdap;

/// <summary>
/// Direct LDAP mode: runs the broker's decision logic (Ship.Broker.Core, the same code a broker runs on a DC) inside the
/// portal, over <see cref="DirectLdapServices"/>' LDAP directory, and hands it to <see cref="BrokerHub"/> so every page and
/// client works unchanged. Its policy is <c>policy.json</c> in the config folder; the answer pepper, the authenticator key,
/// the authenticators, the session ticket key, the SMTP password and which password expiry reminders went out live in the key folder. Notifications and audit forwarding run in the background while it serves. Started with the app when <see cref="LdapModeStore"/> has settings, or by the setup page.
/// </summary>
internal sealed partial class DirectLdapHost(
    LdapModeStore store,
    BrokerTrustStore trust,
    BrokerHub hub,
    IDataProtectionProvider dataProtection,
    ILoggerFactory loggers,
    TimeProvider time,
    DirectLdapOptions options,
    ILogger<DirectLdapHost> logger) : IHostedService, IDisposable
{
    private readonly Lock _gate = new();
    private ServiceProvider? _broker;
    private PortalPolicyFile? _policyFile;
    private BackgroundWork? _background;

    // One for the portal's lifetime: setting direct LDAP up again mustn't give the same file a second writer.
    private readonly FileAuditLog _activity = new(Path.Combine(options.DataPath, "activity"));

    /// <summary>Why direct LDAP mode is configured but not running, or null.</summary>
    public string? Problem { get; private set; }

    public bool IsActive
    {
        get
        {
            lock (_gate)
            {
                return _broker is not null;
            }
        }
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        if (store.Problem is { } problem)
        {
            Fail(problem);
        }
        else if (store.Current is { } settings)
        {
            if (trust.Current is not null)
            {
                // Two ways in at once is never what anyone meant; keep the default (the broker) and say why.
                Fail($"a broker is paired too (broker.json in the config folder). Unpair it or remove the direct LDAP settings ({(store.FromEnvironment ? LdapModeStore.SectionName : LdapModeStore.FileName)}).");
            }
            else
            {
                Activate(settings);
            }
        }

        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <summary>Starts serving requests with <paramref name="settings"/>, replacing whatever ran before.</summary>
    public void Activate(LdapConnectionSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var password = options.PasswordFile;
        var policyFile = PortalPolicyFile.In(options.DataPath);
        var services = new ServiceCollection();
        // Audit forwarding, as on a DC: the broker logic's events also go to the syslog server its policy names.
        // And to the activity log file the console's Activity page reads.
        services.AddSingleton<ILoggerFactory>(provider => new ForwardingLoggerFactory(
            new ForwardingLoggerFactory(loggers, new FileAuditLogLoggerProvider(_activity, time)), ObservabilityServices.LoggerProvider(provider)));
        services.AddSingleton<Ship.Broker.Core.History.IAuditLogReader>(_activity);
        services.AddSingleton(typeof(ILogger<>), typeof(Logger<>));
        services.AddSingleton(time);
        services.AddSingleton<IAnswerPepper>(new AnswerPepperKeyFile(options.KeysPath));
        services.AddSingleton<IAuthenticatorKey>(new AuthenticatorKeyFile(options.KeysPath));
        services.AddSingleton<IReminderStateStore>(new ReminderStateFile(Path.Combine(options.KeysPath, "reminders.json")));
        services.AddSingleton(new Ship.Broker.Core.Admin.OffboardStore(new ReminderStateFile(Path.Combine(options.KeysPath, "offboard.json"))));
        services.AddSingleton(new Ship.Broker.Core.Authenticator.InviteEnrollmentStore(new ReminderStateFile(Path.Combine(options.KeysPath, "invites.json"))));
        services.AddSingleton<Ship.Broker.Core.SecureAccount.ISecureLinkKey>(new SecureLinkKeyFile(options.KeysPath));
        services.AddSingleton(new Ship.Broker.Core.SecureAccount.SecureLinkStorage(Path.Combine(options.KeysPath, "secure-links-used.json")));
        services.AddMailPasswordStore(new MailPasswordFile(Path.Combine(options.KeysPath, "mail-password.bin"), new DataProtectedMailPassword(dataProtection)));
        services.AddPushSecretStores(name => new MailPasswordFile(Path.Combine(options.KeysPath, name), new DataProtectedMailPassword(dataProtection, "Ship.DirectLdap.PushToken.v1." + name)));
        Ship.Broker.Core.Alerts.AlertServices.AddAlertWebhookSecret(services, new MailPasswordFile(Path.Combine(options.KeysPath, "alert-webhook-secret.bin"), new DataProtectedMailPassword(dataProtection, "Ship.DirectLdap.AlertWebhook.v1")));
        services.AddSingleton<IBrokerMailer>(provider =>
        {
            var mail = provider.GetRequiredService<IOptionsMonitor<MailPolicy>>();
            var credentials = provider.GetRequiredService<MailCredentials>();
            return new SmtpBrokerMailer(() => mail.CurrentOrNull(), credentials.PasswordFor, () => credentials.IsSet);
        });
        if (options.Connector is { } connector)
        {
            services.AddSingleton(connector(settings, password));
        }

        // Session tickets keep working when the portal restarts or direct LDAP is set up again (Sessions:PersistentKey).
        services.AddTicketKeyFile(new TicketKeyFileStorage(Path.Combine(options.KeysPath, "ticket-key.bin"))
        {
            CreateFile = PrivateFile.Create,
            Secure = PrivateFile.Secure,
        });
        // Reset tokens and registration email proofs are signed with keys derived from it; with their used lists kept next to it,
        // they keep working across a restart too, once each.
        services.AddSingleton(new UsedTokenStorage(options.KeysPath)
        {
            CreateFile = PrivateFile.Create,
            Secure = PrivateFile.Secure,
        });
        var document = new BrokerPolicyDocument(policyFile);
        services.AddShipBrokerCore(document);
        // The portal's own console stays users only: it's the internet-facing host, so it doesn't get the group and object pages.
        services.AddDirectLdap(settings, password, document.Configuration, limitedObjects: false);
        services.AddDirectLdapAuthenticatorFiles(Path.Combine(options.KeysPath, "authenticators"));
        var answers = dataProtection.CreateProtector("Ship.DirectLdap.SecurityAnswers.v1");
        services.AddDirectLdapResponseFiles(Path.Combine(options.KeysPath, "responses"), answers.Protect, answers.Unprotect);
        var pushDestinations = dataProtection.CreateProtector("Ship.DirectLdap.PushDestinations.v1");
        services.AddDirectLdapPushDestinationFiles(Path.Combine(options.KeysPath, "push"), pushDestinations.Protect, pushDestinations.Unprotect);
        var passkeys = dataProtection.CreateProtector("Ship.DirectLdap.Passkeys.v1");
        services.AddDirectLdapPasskeyFiles(Path.Combine(options.KeysPath, "passkeys"), passkeys.Protect, passkeys.Unprotect);
        var broker = services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true });

        ServiceProvider? previous;
        PortalPolicyFile? previousFile;
        BackgroundWork? previousBackground;
        var background = new BackgroundWork();
        lock (_gate)
        {
            previous = _broker;
            previousFile = _policyFile;
            previousBackground = _background;
            _broker = broker;
            _policyFile = policyFile;
            _background = background;
            Problem = null;
        }

        broker.GetRequiredService<AuthenticatorKeyCheck>().AtStart();
        try
        {
            _ = broker.GetRequiredService<ITicketKey>().Keys;
        }
        catch (InvalidOperationException)
        {
            // Event 5233 says why; sign-in and sessions refuse until the file can be read.
        }

        hub.AttachLocal(broker.GetRequiredService<IBrokerRequestHandler>(), Hello(settings));
        previousBackground?.Dispose();
        previous?.Dispose();
        previousFile?.Dispose();
        // Security notices and password expiry reminders, as the broker service runs them on a DC.
        background.Start(broker.GetRequiredService<NotificationWorker>(), broker.GetRequiredService<AuditForwarder>());
        LogStarted(logger, settings.Flavor, settings.Server, settings.EffectivePort, settings.Security, settings.BindDn, password.Path);
        FileAuditLogReport.Start(_activity, broker.GetRequiredService<ILogger<FileAuditLog>>());
        if (document.Problem is { } policyProblem)
        {
            LogPolicyUnreadable(logger, policyFile.Path, policyProblem);
        }

        if (password.Problem() is { } passwordProblem)
        {
            LogPasswordUnreadable(logger, passwordProblem);
        }
    }

    /// <summary>Stops serving requests (an admin turned direct LDAP off); nobody can sign in until setup is done again.</summary>
    public void Deactivate()
    {
        ServiceProvider? previous;
        PortalPolicyFile? previousFile;
        BackgroundWork? previousBackground;
        lock (_gate)
        {
            previous = _broker;
            previousFile = _policyFile;
            previousBackground = _background;
            _broker = null;
            _policyFile = null;
            _background = null;
        }

        hub.DetachLocal();
        previousBackground?.Dispose();
        previous?.Dispose();
        previousFile?.Dispose();
    }

    /// <summary>
    /// The broker logic's background work (<see cref="NotificationWorker"/>). Disposing stops it and waits a little for it to
    /// finish, so a reminder run saves what it sent before the next one starts on the same file.
    /// </summary>
    private sealed class BackgroundWork : IDisposable
    {
        private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(10);
        private readonly CancellationTokenSource _stop = new();
        private Task _running = Task.CompletedTask;

        public void Start(NotificationWorker worker, AuditForwarder forwarder) =>
            _running = Task.WhenAll(worker.RunAsync(_stop.Token), forwarder.RunAsync(_stop.Token));

        public void Dispose()
        {
            _stop.Cancel();
            try
            {
                _running.Wait(StopTimeout);
            }
            catch (AggregateException)
            {
                // It failed while stopping; it's stopped either way.
            }

            _stop.Dispose();
        }
    }

    public void Dispose() => Deactivate();

    private void Fail(string problem)
    {
        Problem = problem;
        LogUnusable(logger, problem);
    }

    private static BrokerHello Hello(LdapConnectionSettings settings) => new(
        ChannelProtocol.Version,
        typeof(DirectLdapHost).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown",
        settings.Server,
        settings.DnsDomain,
        settings.Flavor == DirectoryFlavor.OpenLdap);

    [LoggerMessage(EventId = 3201, Level = LogLevel.Information, Message = "Direct LDAP mode: {Flavor} at {Server}:{Port} over {Security}, as {BindDn}, with the password from {PasswordFile}.")]
    private static partial void LogStarted(ILogger logger, DirectoryFlavor flavor, string server, int port, LdapSecurity security, string bindDn, string passwordFile);

    [LoggerMessage(EventId = 3202, Level = LogLevel.Error, Message = "Direct LDAP mode can't start: {Problem}")]
    private static partial void LogUnusable(ILogger logger, string problem);

    [LoggerMessage(EventId = 3208, Level = LogLevel.Error, Message = "The service account's password can't be read, so nothing works until it can: {Problem}")]
    private static partial void LogPasswordUnreadable(ILogger logger, string problem);

    [LoggerMessage(EventId = 3006, Level = LogLevel.Error, Message = "{PolicyPath} can't be read, so every feature that reads the policy refuses until it's fixed (saving the fixed file is enough): {Reason}")]
    private static partial void LogPolicyUnreadable(ILogger logger, string policyPath, string reason);
}
