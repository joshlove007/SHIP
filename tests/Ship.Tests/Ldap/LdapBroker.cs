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

    /// <summary>Josh (an admin) and Jane in Staff, Ann in Other, the admin group; AD names or OpenLDAP ones as the flavor has them.</summary>
    public static FakeLdapServer Sample(DirectoryFlavor flavor)
    {
        var server = new FakeLdapServer(flavor);
        var ad = server.IsAd;
        server.Add(Staff, ("objectClass", ["organizationalUnit"]), ("ou", ["Staff"]));
        server.Add(Other, ("objectClass", ["organizationalUnit"]), ("ou", ["Other"]));
        server.AddUser("josh.lovelace", "Josh Lovelace", ad ? $"CN=Josh Lovelace,{Staff}" : $"uid=josh.lovelace,{Staff}", Password, 1201, "josh@example.test");
        server.AddUser("jane.doe", "Jane Doe", ad ? $"CN=Jane Doe,{Staff}" : $"uid=jane.doe,{Staff}", Password, 1202, "jane@example.test");
        server.AddUser("ann.other", "Ann Other", ad ? $"CN=Ann Other,{Other}" : $"uid=ann.other,{Other}", Password, 1203, "ann@example.test");
        server.AddGroup(AdminGroup, $"CN={AdminGroup},{Other}", 1300, Josh(server));
        return server;
    }

    public static string Josh(FakeLdapServer server) => server.IsAd ? $"CN=Josh Lovelace,{Staff}" : $"uid=josh.lovelace,{Staff}";

    public static string Jane(FakeLdapServer server) => server.IsAd ? $"CN=Jane Doe,{Staff}" : $"uid=jane.doe,{Staff}";

    public static string Ann(FakeLdapServer server) => server.IsAd ? $"CN=Ann Other,{Other}" : $"uid=ann.other,{Other}";

    public static LdapBroker Create(FakeLdapServer server, IDictionary<string, string?>? policy = null, FakeLogCollector? logs = null)
    {
        var services = new ServiceCollection();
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
        var document = BrokerPolicyDocument.FromConfiguration(new ConfigurationBuilder().AddInMemoryCollection(settings).Build());
        services.AddShipBrokerCore(document, options =>
        {
            options.MinimumFailureDuration = TimeSpan.Zero;
            options.AnswerHashIterations = TestBroker.AnswerHashIterations;
        });
        services.AddDirectLdapDirectory(server.Settings, document.Configuration);
        return new LdapBroker(server, services.BuildServiceProvider(), clock);
    }

    public Task<BrokerResponse> SendAsync(string operation, object? payload) => Handler.SendAsync(Time, operation, payload);

    public async Task<SessionRequest> SignInAsync(string username = "josh.lovelace")
    {
        var response = await SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest(username, Password, TestBroker.PortalSession));
        Assert.True(response.Success, response.ErrorMessage);
        return new SessionRequest(response.PayloadAs<SignInResult>()!.Ticket, TestBroker.PortalSession);
    }
}
