using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Settings;
using Ship.Channel;
using Ship.Ldap;
using Ship.Ldap.Client;
using Ship.Ldap.Directory;
using Ship.Tests.Broker;

namespace Ship.Tests.Ldap;

/// <summary>
/// The broker's real decision logic over the direct LDAP directory and a <see cref="FakeLdapServer"/>, wired as the portal
/// wires it in direct LDAP mode. Like <see cref="TestBroker"/>, with a small directory of its own.
/// </summary>
internal sealed class LdapBroker
{
    public const string Password = "Correct-Horse-1";
    public const string Staff = $"OU=Staff,{FakeLdapServer.BaseDn}";
    public const string Other = $"OU=Other,{FakeLdapServer.BaseDn}";
    public const string AdminGroup = "SHIP Admins";

    private readonly ServiceProvider _services;

    private LdapBroker(FakeLdapServer server, ServiceProvider services, TimeProvider time)
    {
        Server = server;
        Time = time;
        _services = services;
        Handler = services.GetRequiredService<IBrokerRequestHandler>();
        Directory = services.GetRequiredService<LdapDirectory>();
    }

    public FakeLdapServer Server { get; }

    public IBrokerRequestHandler Handler { get; }

    public LdapDirectory Directory { get; }

    public TimeProvider Time { get; }

    /// <summary>The key folder: authenticators and (with BrokerFiles storage) security answers, as in the portal's /config/keys.</summary>
    public string KeysFolder { get; private init; } = string.Empty;

    /// <summary>Where this broker keeps authenticators (SHIP's encrypted files in direct LDAP mode).</summary>
    public string AuthenticatorFolder => Path.Combine(KeysFolder, "authenticators");

    public string ResponsesFolder => Path.Combine(KeysFolder, "responses");

    /// <summary>Jordan (an admin) and Jane in Staff, Ann in Other, the admin group; AD names or OpenLDAP ones as the flavor has them.</summary>
    public static FakeLdapServer Sample(DirectoryFlavor flavor, string? serviceDn = null)
    {
        var server = new FakeLdapServer(flavor, serviceDn);
        var ad = server.IsAd;
        server.Add(Staff, ("objectClass", ["organizationalUnit"]), ("ou", ["Staff"]), ("name", ["Staff"]));
        server.Add(Other, ("objectClass", ["organizationalUnit"]), ("ou", ["Other"]), ("name", ["Other"]));
        server.AddUser("jordan.langley", "Jordan Langley", ad ? $"CN=Jordan Langley,{Staff}" : $"uid=jordan.langley,{Staff}", Password, 1201, "jordan@example.test");
        server.AddUser("jane.doe", "Jane Doe", ad ? $"CN=Jane Doe,{Staff}" : $"uid=jane.doe,{Staff}", Password, 1202, "jane@example.test");
        server.AddUser("ann.other", "Ann Other", ad ? $"CN=Ann Other,{Other}" : $"uid=ann.other,{Other}", Password, 1203, "ann@example.test");
        server.AddGroup(AdminGroup, $"CN={AdminGroup},{Other}", 1300, Jordan(server));
        return server;
    }

    public static string Jordan(FakeLdapServer server) => server.IsAd ? $"CN=Jordan Langley,{Staff}" : $"uid=jordan.langley,{Staff}";

    public static string Jane(FakeLdapServer server) => server.IsAd ? $"CN=Jane Doe,{Staff}" : $"uid=jane.doe,{Staff}";

    public static string Ann(FakeLdapServer server) => server.IsAd ? $"CN=Ann Other,{Other}" : $"uid=ann.other,{Other}";

    /// <param name="limitedObjects">As a broker wires it (the group and object pages in part); false as the portal's direct LDAP mode.</param>
    /// <param name="services">Extra services, for example a <see cref="FakeMailer"/> as the <see cref="IBrokerMailer"/>.</param>
    /// <param name="policyFile">The policy as a file Settings saves to; replaces <paramref name="policy"/>.</param>
    public static LdapBroker Create(
        FakeLdapServer server,
        IDictionary<string, string?>? policy = null,
        FakeLogCollector? logs = null,
        Action<IServiceCollection>? services = null,
        IPolicyFile? policyFile = null,
        bool limitedObjects = false)
    {
        var collection = new ServiceCollection();
        services?.Invoke(collection);
        return Build(server, policy, logs, collection, policyFile, limitedObjects);
    }

    private static LdapBroker Build(FakeLdapServer server, IDictionary<string, string?>? policy, FakeLogCollector? logs, ServiceCollection services, IPolicyFile? policyFile, bool limitedObjects)
    {
        if (logs is null)
        {
            services.AddSingleton<ILoggerFactory>(NullLoggerFactory.Instance);
            services.AddSingleton(typeof(ILogger<>), typeof(NullLogger<>));
        }
        else
        {
            services.AddLogging(logging => logging.AddProvider(new FakeLoggerProvider(logs)).SetMinimumLevel(LogLevel.Trace));
        }

        var settings = new Dictionary<string, string?> { ["Admin:Group"] = AdminGroup };
        foreach (var (key, value) in policy ?? new Dictionary<string, string?>())
        {
            settings[key] = value;
        }

        var clock = TestBroker.Clock();
        services.AddSingleton<TimeProvider>(clock);
        services.AddSingleton<ILdapConnector>(server);
        var document = policyFile is null
            ? BrokerPolicyDocument.FromConfiguration(new ConfigurationBuilder().AddInMemoryCollection(settings).Build())
            : new BrokerPolicyDocument(policyFile);
        services.AddShipBrokerCore(document, options =>
        {
            options.MinimumFailureDuration = TimeSpan.Zero;
            options.AnswerHashIterations = TestBroker.AnswerHashIterations;
        });
        services.AddDirectLdapDirectory(server.Settings, document.Configuration, limitedObjects);
        // As the portal keeps them: in files of its own (here under the test's output folder, created on first use).
        var keys = Path.Combine(AppContext.BaseDirectory, "ldap-keys", Guid.NewGuid().ToString("N"));
        services.AddDirectLdapAuthenticatorFiles(Path.Combine(keys, "authenticators"));
        var protector = new Microsoft.AspNetCore.DataProtection.EphemeralDataProtectionProvider().CreateProtector("test answers");
        services.AddDirectLdapResponseFiles(Path.Combine(keys, "responses"), protector.Protect, protector.Unprotect);
        return new LdapBroker(server, services.BuildServiceProvider(), clock) { KeysFolder = keys };
    }

    public T Service<T>() where T : notnull => _services.GetRequiredService<T>();

    public Task<BrokerResponse> SendAsync(string operation, object? payload) => Handler.SendAsync(Time, operation, payload);

    public async Task<SessionRequest> SignInAsync(string username = "jordan.langley")
    {
        var response = await SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest(username, Password, TestBroker.PortalSession));
        Assert.True(response.Success, response.ErrorMessage);
        return new SessionRequest(response.PayloadAs<SignInResult>()!.Ticket, TestBroker.PortalSession);
    }
}
