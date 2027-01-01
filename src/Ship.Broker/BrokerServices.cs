using Microsoft.Extensions.Options;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminCreate;
using Ship.Broker.Core.AdminDelegation;
using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.AdminLockout;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Entra;
using Ship.Broker.Core.Family;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.History;
using Ship.Broker.Core.Hygiene;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.PasswordPolicies;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.People;
using Ship.Broker.Core.PushChannels;
using Ship.Broker.Core.Profile;
using Ship.Broker.Core.Queries;
using Ship.Broker.Core.Questions;
using Ship.Broker.Core.Recovery;
using Ship.Broker.Core.RecycleBin;
using Ship.Broker.Core.Registration;
using Ship.Broker.Core.Sessions;
using Ship.Broker.Core.Settings;

namespace Ship.Broker;

/// <summary>What the Windows service plugs into the broker core.</summary>
internal static class BrokerServices
{
    /// <summary>
    /// One <see cref="ActiveDirectory"/> serves <see cref="IAccountDirectory"/> and every feature's directory interface.
    /// A new feature adds its interface here, in the same order as <see cref="BrokerCoreServiceCollectionExtensions.AddShipBrokerCore"/>.
    /// </summary>
    public static IServiceCollection AddActiveDirectory(this IServiceCollection services)
    {
        services.AddSingleton<ActiveDirectory>();
        services.AddSingleton<IAccountDirectory>(Instance);
        services.AddSingleton<IAppAccountDirectory>(Instance);
        services.AddSingleton<IEntraDirectory>(Instance);
        services.AddSingleton<IRegistrationDirectory>(Instance);
        services.AddSingleton<IQuestionsDirectory>(Instance);
        services.AddSingleton<IAuthenticatorDirectory>(Instance);
        services.AddSingleton<IRecoveryDirectory>(Instance);
        services.AddSingleton<IProfileDirectory>(Instance);
        services.AddSingleton<IAdminDirectory>(Instance);
        services.AddSingleton<IAdminObjectDirectory>(Instance);
        services.AddSingleton<IAdminSecretsDirectory>(Instance);
        services.AddSingleton<IAdminAccountDirectory>(Instance);
        services.AddSingleton<IAdminCreateDirectory>(Instance);
        services.AddSingleton<IQueryDirectory>(Instance);
        services.AddSingleton<IAdminLifecycleDirectory>(Instance);
        services.AddSingleton<IRecycleBinDirectory>(Instance);
        services.AddSingleton<IPasswordPolicyDirectory>(Instance);
        services.AddSingleton<Ship.Broker.Core.DirectoryFeed.IDirectoryFeedSource>(Instance);
        services.AddSingleton<IAdminDelegationDirectory>(Instance);
        services.AddSingleton<ISignInActivityDirectory>(Instance);
        services.AddSingleton<ICleanupDirectory>(Instance);
        services.AddSingleton<IFamilyDirectory>(Instance);
        services.AddSingleton<IPeopleDirectory>(Instance);
        services.AddSingleton<IHelpdeskDirectory>(Instance);
        services.AddSingleton<ISettingsDirectory>(Instance);
        services.AddSingleton<INotificationDirectory>(Instance);
        services.AddSingleton<Ship.Broker.Core.Setup.ISetupDirectory>(Instance);
        return services;

        static ActiveDirectory Instance(IServiceProvider provider) => provider.GetRequiredService<ActiveDirectory>();
    }

    /// <summary>
    /// Saved queries in <c>queries.json</c> in the data folder, written in one step and owned like the policy file. Registered
    /// before the broker core, which otherwise keeps them in memory.
    /// </summary>
    public static IServiceCollection AddSavedQueryFile(this IServiceCollection services) =>
        services.AddSingleton<ISavedQueryStore>(new SavedQueryFile(Path.Combine(BrokerDataDirectory.Path, "queries.json"), BrokerDataDirectory.Protect));

    /// <summary>
    /// The activity log: the broker's own events in the Application log, which it reads itself. Registered before the broker
    /// core, which otherwise refuses the activity log.
    /// </summary>
    public static IServiceCollection AddEventLogAudit(this IServiceCollection services) =>
        services.AddSingleton<IAuditLogReader, EventLogAuditReader>();

    /// <summary>
    /// Which password expiry reminders went out, in <c>reminders.json</c> in the data folder, written in one step and owned like
    /// the policy file. Registered before the broker core, which otherwise keeps it in memory (and would remind again after a restart).
    /// </summary>
    public static IServiceCollection AddReminderStateFile(this IServiceCollection services) =>
        services.AddSingleton<IReminderStateStore>(new ReminderStateFile(Path.Combine(BrokerDataDirectory.Path, "reminders.json"), BrokerDataDirectory.Protect))
            .AddSingleton(new Ship.Broker.Core.Alerts.AlertStateStore(new ReminderStateFile(Path.Combine(BrokerDataDirectory.Path, "alerts.json"), BrokerDataDirectory.Protect)));

    /// <summary>
    /// The groups each offboarding removed, in <c>offboard.json</c> in the data folder, written in one step and owned like the
    /// policy file. Registered before the broker core, which otherwise keeps it in memory.
    /// </summary>
    public static IServiceCollection AddOffboardStateFile(this IServiceCollection services) =>
        services.AddSingleton(new Core.Admin.OffboardStore(
            new ReminderStateFile(Path.Combine(BrokerDataDirectory.Path, "offboard.json"), BrokerDataDirectory.Protect)));

    /// <summary>
    /// Who still has to set up an authenticator app after an invite, in <c>invites.json</c> in the data folder, written in one
    /// step and owned like the policy file. Registered before the broker core, which otherwise keeps it in memory.
    /// </summary>
    public static IServiceCollection AddInviteStateFile(this IServiceCollection services) =>
        services.AddSingleton(new Core.Authenticator.InviteEnrollmentStore(
            new ReminderStateFile(Path.Combine(BrokerDataDirectory.Path, "invites.json"), BrokerDataDirectory.Protect)));

    /// <summary>
    /// What scheduled stale account cleanup remembers (who was warned when, and its latest reports), in <c>cleanup.json</c> in
    /// the data folder, written in one step and owned like the policy file. Registered before the broker core, which otherwise
    /// keeps it in memory (and would warn everyone again after a restart).
    /// </summary>
    public static IServiceCollection AddCleanupStateFile(this IServiceCollection services) =>
        services.AddSingleton<ICleanupStore>(new CleanupStateFile(Path.Combine(BrokerDataDirectory.Path, "cleanup.json"), BrokerDataDirectory.Protect));

    /// <summary>
    /// The admins' "This is a person" and "Not a person" choices for the directory feed, in <c>person-kinds.json</c> in the data
    /// folder, written in one step and owned like the policy file. Registered before the broker core, which otherwise keeps
    /// them in memory.
    /// </summary>
    public static IServiceCollection AddPersonKindFile(this IServiceCollection services) =>
        services.AddSingleton<Core.DirectoryFeed.IPersonKindStore>(new Core.DirectoryFeed.PersonKindFile(Path.Combine(BrokerDataDirectory.Path, "person-kinds.json"), BrokerDataDirectory.Protect));

    /// <summary>
    /// What family accounts remember (schedules, extensions to take back, pauses and bedtime), in <c>family.json</c> in the data
    /// folder, written in one step and owned like the policy file. Registered before the broker core, which otherwise keeps it in
    /// memory (and would forget extensions to take back after a restart).
    /// </summary>
    public static IServiceCollection AddFamilyStateFile(this IServiceCollection services) =>
        services.AddSingleton<IFamilyStore>(new FamilyStateFile(Path.Combine(BrokerDataDirectory.Path, "family.json"), BrokerDataDirectory.Protect));

    /// <summary>
    /// Secrets on this DC: the answer pepper and the encrypted answer files for <see cref="ResponseStorage.BrokerFiles"/>, the
    /// key and the list of used links for "Wasn't me" links, the authenticator key and encrypted authenticator files for
    /// <see cref="AuthenticatorStorage.BrokerFiles"/>, and the encrypted push destination files for
    /// <see cref="PushDestinationStorage.BrokerFiles"/>, and the session ticket key (<see cref="BrokerTicketKey"/>) with the lists
    /// of used reset tokens and registration email proofs signed with keys derived from it, and the OpenID Connect signing keys
    /// (<see cref="CngOidcKeyStore"/>). Registered before the broker core, which only adds in-memory keys when the host has none.
    /// </summary>
    public static IServiceCollection AddBrokerSecrets(this IServiceCollection services)
    {
        services.AddSingleton<IAnswerPepper, AnswerPepperFile>();
        services.AddSingleton<IResponseStore, BrokerResponseFiles>();
        services.AddSingleton<IAuthenticatorKey, AuthenticatorKeyFile>();
        services.AddSingleton<IAuthenticatorStore, BrokerAuthenticatorFiles>();
        services.AddSingleton<Ship.WebAuthn.IPasskeyStore>(BrokerPasskeyFiles.Create(Path.Combine(BrokerDataDirectory.Path, "passkeys")));
        services.AddSingleton<IPushDestinationStore, BrokerPushDestinationFiles>();
        services.AddSingleton<Core.SecureAccount.ISecureLinkKey, SecureLinkKeyFile>();
        services.AddSingleton(new Core.SecureAccount.SecureLinkStorage(Path.Combine(BrokerDataDirectory.Path, "secure-links-used.json"), BrokerDataDirectory.Protect));
        services.AddTicketKeyFile(BrokerTicketKey.Storage);
        services.AddSingleton(BrokerTicketKey.UsedTokens);
        services.AddSingleton<Core.Oidc.IOidcKeyStore>(new CngOidcKeyStore(CngOidcKeyStore.DefaultStatePath));
        return services;
    }

    /// <summary>
    /// Mail over SMTP, configured by the <c>Mail</c> section of policy.json (bound by the broker core), with the password
    /// in its DPAPI file, which Settings can replace too. The push channels' tokens are kept the same way, one file each.
    /// </summary>
    public static IServiceCollection AddSmtpMail(this IServiceCollection services)
    {
        services.AddMailPasswordStore(MailPassword.Open());
        services.AddPushSecretStores(MailPassword.OpenPushToken);
        Ship.Broker.Core.Alerts.AlertServices.AddAlertWebhookSecret(services, MailPassword.OpenPushToken("alert-webhook-secret.bin"));
        services.AddSingleton<IBrokerMailer>(provider =>
        {
            var policy = provider.GetRequiredService<IOptionsMonitor<MailPolicy>>();
            var credentials = provider.GetRequiredService<MailCredentials>();
            return new SmtpBrokerMailer(() => policy.CurrentOrNull(), credentials.PasswordFor, () => credentials.IsSet);
        });
        return services;
    }
}
