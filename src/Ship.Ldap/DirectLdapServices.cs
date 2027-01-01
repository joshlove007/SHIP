using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminCreate;
using Ship.Broker.Core.AdminDelegation;
using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.AdminLockout;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Entra;
using Ship.Broker.Core.Helpdesk;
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
using Ship.Broker.Core.Settings;
using Ship.Ldap.Client;
using Ship.Ldap.Directory;

namespace Ship.Ldap;

/// <summary>What direct LDAP mode plugs into the broker core, in place of the broker's Active Directory class.</summary>
public static class DirectLdapServices
{
    /// <summary>
    /// One <see cref="LdapDirectory"/> serves <see cref="IAccountDirectory"/> and every feature's directory interface, and
    /// the <see cref="DirectLdapPolicy"/> section joins the policy. A new feature adds its interface here and in the broker's
    /// BrokerServices.
    /// </summary>
    /// <param name="policy">The same policy the broker core was given (<see cref="BrokerPolicyDocument.Configuration"/>).</param>
    /// <param name="limitedObjects">
    /// Whether the console also offers browsing, groups and creating objects (<see cref="IAdminObjectDirectory.IsLimited"/>) over Active
    /// Directory and Samba. A broker does; the portal's direct LDAP mode passes false, so its console stays users only.
    /// </param>
    public static IServiceCollection AddDirectLdap(
        this IServiceCollection services, LdapConnectionSettings settings, BindPasswordFile password, IConfiguration policy, bool limitedObjects = true)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(password);
        services.TryAddSingleton<ILdapConnector>(provider => new NovellLdapConnector(
            settings, password, provider.GetRequiredService<Microsoft.Extensions.Logging.ILogger<NovellLdapConnector>>()));
        return services.AddDirectLdapDirectory(settings, policy, limitedObjects);
    }

    /// <summary>The directory over an <see cref="ILdapConnector"/> the caller registered (a fake one in tests).</summary>
    internal static IServiceCollection AddDirectLdapDirectory(
        this IServiceCollection services, LdapConnectionSettings settings, IConfiguration policy, bool limitedObjects = false)
    {
        ArgumentNullException.ThrowIfNull(policy);
        services.AddSingleton(settings);
        services.AddSingleton(new LdapHostOptions(limitedObjects));
        services.AddBrokerPolicy<DirectLdapPolicy>(policy, DirectLdapPolicy.SectionName);
        services.AddSingleton<LdapDirectory>();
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
        services.AddSingleton<IAdminDelegationDirectory>(Instance);
        services.AddSingleton<ISignInActivityDirectory>(Instance);
        services.AddSingleton<Ship.Broker.Core.Hygiene.ICleanupDirectory>(Instance);
        services.AddSingleton<Ship.Broker.Core.Family.IFamilyDirectory>(Instance);
        services.AddSingleton<IPeopleDirectory>(Instance);
        services.AddSingleton<IHelpdeskDirectory>(Instance);
        services.AddSingleton<ISettingsDirectory>(Instance);
        services.AddSingleton<INotificationDirectory>(Instance);
        services.AddSingleton<Ship.Broker.Core.Setup.ISetupDirectory>(Instance);
        services.AddSingleton<ISettingsCheck, DirectLdapSettingsCheck>();
        return services;

        static LdapDirectory Instance(IServiceProvider provider) => provider.GetRequiredService<LdapDirectory>();
    }

    /// <summary>
    /// Keeps authenticator apps in files in <paramref name="folder"/> (SHIP's encrypted files; the attribute storage needs the
    /// broker). The host registers the authenticator key itself, before the broker core, as it does the answer key.
    /// </summary>
    public static IServiceCollection AddDirectLdapAuthenticatorFiles(this IServiceCollection services, string folder)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(folder);
        return services.AddSingleton<IAuthenticatorStore>(provider => new LdapAuthenticatorFiles(folder, provider.GetRequiredService<LdapDirectory>()));
    }

    /// <summary>Keeps passkeys in files in <paramref name="folder"/>, each encrypted with <paramref name="protect"/>.</summary>
    public static IServiceCollection AddDirectLdapPasskeyFiles(this IServiceCollection services, string folder, Func<byte[], byte[]> protect, Func<byte[], byte[]> unprotect)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(folder);
        ArgumentNullException.ThrowIfNull(protect);
        ArgumentNullException.ThrowIfNull(unprotect);
        services.AddSingleton<Ship.Broker.Core.Passkeys.IPasskeyAdminScope>(provider => new LdapPasskeyScope(provider.GetRequiredService<LdapDirectory>()));
        return services.AddSingleton<Ship.WebAuthn.IPasskeyStore>(new Ship.WebAuthn.FilePasskeyStore(
            folder,
            path =>
            {
                byte[] stored;
                try
                {
                    // Another broker may replace the file meanwhile: this read lets it, and finishes with the old one.
                    using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
                    stored = new byte[stream.Length];
                    stream.ReadExactly(stored);
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
                {
                    return null;
                }

                // Outside the catch: a key that can't be found fails the read, never passes for "no passkeys".
                return unprotect(stored);
            },
            (path, bytes) =>
            {
                PrivateFile.CreateFolder(folder);
                PrivateFile.Replace(path, protect(bytes));
            },
            () => PrivateFile.CreateFolder(folder)));
    }

    /// <summary>
    /// Keeps security answers in files in <paramref name="folder"/> when <c>SecurityQuestions:Storage</c> is
    /// <c>BrokerFiles</c>, each encrypted with <paramref name="protect"/> (the host's data protection).
    /// </summary>
    public static IServiceCollection AddDirectLdapResponseFiles(this IServiceCollection services, string folder, Func<byte[], byte[]> protect, Func<byte[], byte[]> unprotect)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(folder);
        ArgumentNullException.ThrowIfNull(protect);
        ArgumentNullException.ThrowIfNull(unprotect);
        return services.AddSingleton<IResponseStore>(provider => new LdapResponseFiles(folder, provider.GetRequiredService<LdapDirectory>(), protect, unprotect));
    }

    /// <summary>
    /// Keeps push destinations in files in <paramref name="folder"/> when <c>PushChannels:Storage</c> is <c>BrokerFiles</c>,
    /// each encrypted with <paramref name="protect"/> (the host's data protection) around a value sealed to the account.
    /// </summary>
    public static IServiceCollection AddDirectLdapPushDestinationFiles(this IServiceCollection services, string folder, Func<byte[], byte[]> protect, Func<byte[], byte[]> unprotect)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(folder);
        ArgumentNullException.ThrowIfNull(protect);
        ArgumentNullException.ThrowIfNull(unprotect);
        return services.AddSingleton<IPushDestinationStore>(new PushDestinationFileStore(
            folder,
            path => File.Exists(path) ? unprotect(File.ReadAllBytes(path)) : null,
            (path, bytes) =>
            {
                var sealedBytes = protect(bytes);
                Array.Clear(bytes);
                // Made here first, so the folder is the app's alone from the start.
                PrivateFile.CreateFolder(folder);
                PrivateFile.Replace(path, sealedBytes);
            }));
    }
}

/// <summary>What the host of <see cref="LdapDirectory"/> offers: see <c>AddDirectLdap</c>.</summary>
internal sealed record LdapHostOptions(bool LimitedObjects);
