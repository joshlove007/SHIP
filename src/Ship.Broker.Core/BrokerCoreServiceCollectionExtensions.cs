using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminCreate;
using Ship.Broker.Core.AdminDelegation;
using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.AdminLockout;
using Ship.Broker.Core.AppTiles;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.ContactVerification;
using Ship.Broker.Core.Dock;
using Ship.Broker.Core.Entra;
using Ship.Broker.Core.Family;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.History;
using Ship.Broker.Core.Hygiene;
using Ship.Broker.Core.ImportExport;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Observability;
using Ship.Broker.Core.Oidc;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordPolicies;
using Ship.Broker.Core.PasswordQuality;
using Ship.Broker.Core.Passwords;
using Ship.Broker.Core.People;
using Ship.Broker.Core.Profile;
using Ship.Broker.Core.ProofOfWork;
using Ship.Broker.Core.PushChannels;
using Ship.Broker.Core.PwmImport;
using Ship.Broker.Core.Queries;
using Ship.Broker.Core.Questions;
using Ship.Broker.Core.Recovery;
using Ship.Broker.Core.RecycleBin;
using Ship.Broker.Core.Registration;
using Ship.Broker.Core.Reports;
using Ship.Broker.Core.SecureAccount;
using Ship.Broker.Core.Sessions;
using Ship.Broker.Core.Settings;
using Ship.Broker.Core.Setup;
using Ship.Channel;

namespace Ship.Broker.Core;

public static class BrokerCoreServiceCollectionExtensions
{
    /// <summary>
    /// Registers the broker's decision logic and every operation. The host supplies the directory (Active Directory on a
    /// DC, a fake in tests): an <see cref="IAccountDirectory"/> plus each feature's own interface, such as
    /// <see cref="IRegistrationDirectory"/>. It may also supply a real <see cref="IBrokerMailer"/>.
    /// </summary>
    /// <param name="policy">
    /// The broker's policy, already loaded (a test's dictionary, for example). Changes saved in Settings stay in memory.
    /// Each feature binds its own section with <see cref="BrokerPolicy.AddBrokerPolicy{TPolicy}"/>.
    /// </param>
    public static IServiceCollection AddShipBrokerCore(this IServiceCollection services, IConfiguration policy, Action<BrokerOperationOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return services.AddShipBrokerCore(BrokerPolicyDocument.FromConfiguration(policy), configure);
    }

    /// <param name="policyFile">
    /// Where the broker's policy is kept (<c>C:\ProgramData\SHIP Broker\policy.json</c> on a DC). Settings saves changes there
    /// and picks up changes made to it by hand.
    /// </param>
    public static IServiceCollection AddShipBrokerCore(this IServiceCollection services, IPolicyFile policyFile, Action<BrokerOperationOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(policyFile);
        return services.AddShipBrokerCore(new BrokerPolicyDocument(policyFile), configure);
    }

    /// <param name="document">The broker's policy, already read from its file (so the host can report a file it couldn't use).</param>
    public static IServiceCollection AddShipBrokerCore(this IServiceCollection services, BrokerPolicyDocument document, Action<BrokerOperationOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(document);
        var options = new BrokerOperationOptions();
        configure?.Invoke(options);
        var policy = document.Configuration;

        services.AddOptions();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IBrokerMailer, UnconfiguredMailer>();
        services.AddSingleton(options);
        services.AddSingleton(document);
        services.AddSingleton(new WrittenPolicy(policy));

        // Shared by every feature: routing requests to operations, session tickets and one-time codes.
        services.AddSingleton<IBrokerRequestHandler, BrokerOperationRouter>();
        services.AddSingleton(_ => new DirectoryWriteLock());
        services.AddSingleton<IBrokerOperation, PingOperation>();
        services.AddBrokerPolicy<SessionsPolicy>(policy, SessionsPolicy.SectionName);
        services.TryAddSingleton<ITicketKey, EphemeralTicketKey>();
        services.TryAddSingleton(UsedTokenStorage.InMemory);
        services.AddSingleton<SessionTicketService>();
        services.AddSingleton<ConfirmationStore>();
        services.AddSingleton<SessionResolver>();
        services.AddSingleton<OneTimeCodeService>();

        // Features, one line each. Each binds its own policy.json section and registers its services and operations.
        services.AddPasswords();
        services.AddPasswordQuality(policy);
        services.AddMail(policy);
        services.AddPushChannels(policy);
        services.AddObservability(policy);
        services.AddEntraSignIn(policy);
        services.AddOidc(policy);
        Ship.Broker.Core.DirectoryFeed.DirectoryFeed.Register(services);
        services.AddRegistration(policy);
        services.AddQuestions(policy);
        services.AddAuthenticator(policy);
        Ship.Broker.Core.Passkeys.PasskeyServices.AddPasskeys(services, policy);
        services.AddRecovery(policy);
        services.AddProofOfWork(policy);
        services.AddDock(policy);
        services.AddProfile(policy);
        services.AddContactVerification();
        services.AddSecureAccount(policy);
        services.AddNotifications(policy);
        services.AddAdmin(policy);
        services.AddAdminCreate(policy);
        services.AddQueries(policy);
        services.AddImportExport(policy);
        services.AddAdminLifecycle(policy);
        services.AddRecycleBin(policy);
        services.AddPasswordPolicies(policy);
        services.AddHistory(policy);
        services.AddAdminDelegation(policy);
        services.AddHelpdesk(policy);
        services.AddAdminLockout(policy);
        services.AddHygiene(policy);
        services.AddFamily(policy);
        services.AddReports(policy);
        services.AddPeople(policy);
        services.AddAppTiles(policy);
        services.AddSettings();
        services.AddBrokerPolicy<AppAccountsPolicy>(policy, AppAccountsPolicy.SectionName);
        services.AddSingleton<AppAccountRecords>();
        services.AddSingleton<AppAccountGuard>();
        services.AddSingleton<AppAccountRegistrar>();
        services.AddSingleton<Operations.IBrokerOperation, AppAccountGetOperation>();
        services.AddSetup();
        services.AddPwmImport();
        return services;
    }
}
