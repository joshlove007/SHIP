using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Channel;

namespace Ship.Tests.Broker;

/// <summary>
/// The broker's real decision logic, wired exactly as the Windows service wires it, over a fake directory. Broker tests
/// follow one pattern: a <see cref="FakeDirectory"/>, a clock from <see cref="Clock"/>, the feature's policy as a
/// dictionary, a broker created on first use, and <see cref="SendAsync"/> and <see cref="SignInAsync"/> to talk to it.
/// </summary>
internal static class TestBroker
{
    /// <summary>A portal session id that passes the broker's checks.</summary>
    public const string PortalSession = "portal-session-0123456789";

    /// <summary>Security answers are hashed with far fewer iterations than on a DC, to keep tests fast.</summary>
    public const int AnswerHashIterations = 1000;

    /// <summary>A clock that only moves when the test says so, starting at the same moment in every test.</summary>
    public static FakeTimeProvider Clock() => new(new DateTimeOffset(2026, 12, 17, 12, 0, 0, TimeSpan.Zero));

    /// <param name="policy">Broker policy settings, like policy.json on a DC, e.g. ["Registration:Enabled"] = "true".</param>
    /// <param name="services">Extra broker services, for example a <see cref="FakeMailer"/> as the <see cref="IBrokerMailer"/>.</param>
    /// <param name="logs">Collects the broker's log messages, for tests about the audit trail.</param>
    public static IBrokerRequestHandler Create(
        IAccountDirectory directory,
        TimeProvider timeProvider,
        TimeSpan? minimumFailureDuration = null,
        IDictionary<string, string?>? policy = null,
        Action<IServiceCollection>? services = null,
        FakeLogCollector? logs = null)
    {
        var collection = new ServiceCollection();
        collection.AddSingleton(timeProvider);
        if (logs is null)
        {
            collection.AddSingleton<ILoggerFactory>(NullLoggerFactory.Instance);
            collection.AddSingleton(typeof(ILogger<>), typeof(NullLogger<>));
        }
        else
        {
            collection.AddLogging(logging => logging.AddProvider(new FakeLoggerProvider(logs)).SetMinimumLevel(LogLevel.Trace));
        }

        collection.AddSingleton(directory);
        // A fake that also implements feature interfaces (IProfileDirectory, ...) serves those too.
        foreach (var feature in directory.GetType().GetInterfaces().Where(type => type != typeof(IAccountDirectory) && type.Assembly == typeof(IAccountDirectory).Assembly))
        {
            collection.AddSingleton(feature, directory);
        }

        services?.Invoke(collection);
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(policy ?? new Dictionary<string, string?>()).Build();
        collection.AddShipBrokerCore(configuration, options =>
        {
            options.MinimumFailureDuration = minimumFailureDuration ?? TimeSpan.Zero;
            options.AnswerHashIterations = AnswerHashIterations;
        });
        return collection.BuildServiceProvider().GetRequiredService<IBrokerRequestHandler>();
    }

    /// <summary>Sends one request the way the portal does, issued now and valid for 30 seconds.</summary>
    public static Task<BrokerResponse> SendAsync(this IBrokerRequestHandler broker, TimeProvider time, string operation, object? payload)
    {
        var now = time.GetUtcNow();
        var element = payload is null ? (JsonElement?)null : JsonSerializer.SerializeToElement(payload, ChannelProtocol.JsonOptions);
        return broker.HandleAsync(new BrokerRequest(Guid.NewGuid(), operation, now, now.AddSeconds(30), element), TestContext.Current.CancellationToken);
    }

    /// <summary>Signs in with the right password and returns the session the portal would keep.</summary>
    public static async Task<SessionRequest> SignInAsync(this IBrokerRequestHandler broker, TimeProvider time, string username = "josh.lovelace")
    {
        var response = await broker.SendAsync(time, BrokerOperations.SignInWithPassword, new PasswordSignInRequest(username, FakeDirectory.Password, PortalSession));
        Assert.True(response.Success, response.ErrorMessage);
        return new SessionRequest(response.PayloadAs<SignInResult>()!.Ticket, PortalSession);
    }
}
