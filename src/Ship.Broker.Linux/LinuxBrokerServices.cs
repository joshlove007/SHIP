using Microsoft.Extensions.Options;
using Ship.Broker.Core;
using Ship.Broker.Core.Backup;
using Ship.Broker.Core.Family;
using Ship.Broker.Core.Hygiene;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Queries;
using Ship.Broker.Core.PushChannels;
using Ship.Broker.Core.Sessions;
using Ship.Broker.Core.Settings;
using Ship.Broker.Linux.Storage;
using Ship.Ldap;
using Ship.Ldap.History;

namespace Ship.Broker.Linux;

/// <summary>
/// What the Linux broker plugs into the broker core: the directory over LDAP (<see cref="DirectLdapServices"/>, the same
/// directory classes direct LDAP mode uses, so a feature that works there works here), and every secret and piece of state in the
/// data folder in place of the Windows broker's DPAPI files and Application log. Unlike direct LDAP mode inside the portal,
/// the portal holds none of it: this process runs next to the directory and pairs with the portal over the same pinned channel
/// as the Windows broker.
/// </summary>
internal static class LinuxBrokerServices
{
    /// <summary>
    /// Registers the broker core and the LDAP directory with the data folder's files. A host (or a test) that registers an
    /// <c>ILdapConnector</c> first keeps it; otherwise the real connection is made, with the password read from
    /// <paramref name="password"/> for every new connection.
    /// </summary>
    public static IServiceCollection AddLinuxBroker(
        this IServiceCollection services,
        BrokerFolder folder,
        LdapConnectionSettings ldap,
        BindPasswordFile password,
        BrokerPolicyDocument policy,
        Action<BrokerOperationOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(folder);
        ArgumentNullException.ThrowIfNull(policy);
        var sealer = SecretSealer.In(folder);
        services.AddSingleton(folder);
        services.AddSingleton(sealer);
        services.AddSingleton<Ship.Broker.Core.Questions.IAnswerPepper>(new AnswerPepperKeyFile(folder));
        services.AddSingleton<Ship.Broker.Core.Authenticator.IAuthenticatorKey>(new AuthenticatorKeyFile(folder));
        services.AddSingleton<Ship.Broker.Core.SecureAccount.ISecureLinkKey>(new SecureLinkKeyFile(folder));
        services.AddSingleton(new Ship.Broker.Core.SecureAccount.SecureLinkStorage(folder.In("secure-links-used.json"), PrivateFiles.Secure));

        // The OpenID Connect provider ("Sign in with SHIP") signs with keys kept in the data folder.
        services.AddSingleton<Ship.Broker.Core.Oidc.IOidcKeyStore>(new FileOidcKeyStore(folder, sealer));

        // Admins' saved queries, password expiry reminders, scheduled cleanup and family accounts: one file each, replaced in one step.
        services.AddSingleton<ISavedQueryStore>(new SavedQueryFile(folder.In("queries.json"), PrivateFiles.Secure));
        services.AddSingleton<IReminderStateStore>(new ReminderStateFile(folder.In("reminders.json"), PrivateFiles.Secure));
        services.AddSingleton(new Ship.Broker.Core.Alerts.AlertStateStore(new ReminderStateFile(folder.In("alerts.json"), PrivateFiles.Secure)));
        services.AddSingleton(new Ship.Broker.Core.Admin.OffboardStore(new ReminderStateFile(folder.In("offboard.json"), PrivateFiles.Secure)));
        services.AddSingleton(new Ship.Broker.Core.Authenticator.InviteEnrollmentStore(new ReminderStateFile(folder.In("invites.json"), PrivateFiles.Secure)));
        services.AddSingleton<ICleanupStore>(new CleanupStateFile(folder.In("cleanup.json"), PrivateFiles.Secure));
        services.AddSingleton<IFamilyStore>(new FamilyStateFile(folder.In("family.json"), PrivateFiles.Secure));
        services.AddSingleton<Ship.Broker.Core.DirectoryFeed.IPersonKindStore>(new Ship.Broker.Core.DirectoryFeed.PersonKindFile(folder.In("person-kinds.json"), PrivateFiles.Secure));

        // Mail over SMTP, with the password (and each push channel's token) sealed in a file of its own, bound to the server it's for.
        services.AddMailPasswordStore(new MailPasswordFile(folder.In("mail-password.bin"), sealer.For("SMTP password")));
        services.AddPushSecretStores(name => new MailPasswordFile(folder.In(name), sealer.For("push token " + name)));
        Ship.Broker.Core.Alerts.AlertServices.AddAlertWebhookSecret(services, new MailPasswordFile(folder.In("alert-webhook-secret.bin"), sealer.For("alert webhook secret")));
        services.AddSingleton<IBrokerMailer>(provider =>
        {
            var mail = provider.GetRequiredService<IOptionsMonitor<MailPolicy>>();
            var credentials = provider.GetRequiredService<MailCredentials>();
            return new SmtpBrokerMailer(() => mail.CurrentOrNull(), credentials.PasswordFor, () => credentials.IsSet);
        });

        // Session tickets survive a restart (Sessions:PersistentKey); reset tokens and registration proofs are signed with keys
        // derived from that key, with their used lists kept next to it so each still works only once.
        services.AddTicketKeyFile(TicketKeyStorage(folder));
        services.AddSingleton(new UsedTokenStorage(folder.Path)
        {
            CreateFile = PrivateFiles.Create,
            Secure = PrivateFiles.Secure,
        });

        // The activity log: SHIP's events in the data folder, hash-chained (the Windows broker reads its Application log instead).
        var activity = new FileAuditLog(ActivityFolder(folder));
        services.AddSingleton(activity);
        services.AddSingleton<Ship.Broker.Core.History.IAuditLogReader>(activity);

        services.AddShipBrokerCore(policy, configure);
        services.AddSingleton<IBackupSource>(new LinuxBackupSource(folder));
        services.AddBackups(policy.Configuration);
        services.AddDirectLdap(ldap, password, policy.Configuration);
        services.AddDirectLdapAuthenticatorFiles(folder.In("authenticators"));
        var answers = sealer.For("security answers");
        services.AddDirectLdapResponseFiles(folder.In("responses"), answers.Protect, answers.Unprotect);
        var destinations = sealer.For("push destinations");
        services.AddDirectLdapPushDestinationFiles(folder.In("push"), destinations.Protect, destinations.Unprotect);
        var passkeys = sealer.For("passkeys");
        services.AddDirectLdapPasskeyFiles(folder.In("passkeys"), passkeys.Protect, passkeys.Unprotect);
        return services;
    }

    /// <summary>The activity log's folder, as the broker and <c>ship-broker activity verify</c> both use it.</summary>
    public static string ActivityFolder(BrokerFolder folder) => folder.In("activity");

    /// <summary>The session ticket key's file, as the broker and <c>ship-broker sessions rotate-key</c> both use it.</summary>
    public static TicketKeyFileStorage TicketKeyStorage(BrokerFolder folder) => new(folder.In("ticket-key.bin"))
    {
        CreateFile = PrivateFiles.Create,
        Secure = PrivateFiles.Secure,
    };
}
