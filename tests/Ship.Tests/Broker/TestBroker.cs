using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Settings;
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

    /// <summary>The most an answer may cost to check, lowered like <see cref="AnswerHashIterations"/>.</summary>
    public const int MaxAnswerCost = 5000;

    /// <summary>A clock that only moves when the test says so, starting at the same moment in every test.</summary>
    public static FakeTimeProvider Clock() => new(new DateTimeOffset(2026, 12, 17, 12, 0, 0, TimeSpan.Zero));

    /// <summary>
    /// Moves the fake clock forward in small steps until every task finishes, and returns how far it had gone when each one
    /// did. A request that waits out a minimum time measures it from when it started, so this works however far it got
    /// before its delay began (advancing once, before the delay exists, would leave it waiting forever). Fails after
    /// <paramref name="max"/> of fake time.
    /// </summary>
    public static async Task<TimeSpan[]> AdvanceUntilDoneAsync(FakeTimeProvider time, TimeSpan max, params Task[] tasks)
    {
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(tasks);
        var step = TimeSpan.FromMilliseconds(100);
        var advanced = TimeSpan.Zero;
        var done = new TimeSpan?[tasks.Length];
        while (true)
        {
            // Lets the requests run up to their next wait on the clock before time moves on.
            await Task.Delay(1, TestContext.Current.CancellationToken);
            for (var i = 0; i < tasks.Length; i++)
            {
                if (done[i] is null && tasks[i].IsCompleted)
                {
                    done[i] = advanced;
                }
            }

            if (done.All(when => when is not null))
            {
                break;
            }

            Assert.True(advanced <= max, $"Still not done after {advanced} of fake time.");
            time.Advance(step);
            advanced += step;
        }

        await Task.WhenAll(tasks);
        return [.. done.Select(when => when!.Value)];
    }

    /// <param name="policy">Broker policy settings, like policy.json on a DC, e.g. ["Registration:Enabled"] = "true".</param>
    /// <param name="services">Extra broker services, for example a <see cref="FakeMailer"/> as the <see cref="IBrokerMailer"/>.</param>
    /// <param name="logs">Collects the broker's log messages, for tests about the audit trail.</param>
    /// <param name="policyFile">The policy as a file Settings saves to and a test can edit by hand; replaces <paramref name="policy"/>.</param>
    /// <param name="policies">Extra policy sections, bound from the broker's live policy (for example a test class for Settings).</param>
    /// <param name="built">Sees the broker's services once they're built, for tests that look inside.</param>
    /// <param name="options">Changes the broker's operation options after the test defaults.</param>
    public static IBrokerRequestHandler Create(
        IAccountDirectory directory,
        TimeProvider timeProvider,
        TimeSpan? minimumFailureDuration = null,
        IDictionary<string, string?>? policy = null,
        Action<IServiceCollection>? services = null,
        FakeLogCollector? logs = null,
        IPolicyFile? policyFile = null,
        Action<IServiceCollection, IConfiguration>? policies = null,
        Action<IServiceProvider>? built = null,
        Action<Ship.Broker.Core.Operations.BrokerOperationOptions>? options = null)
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
        void Configure(Ship.Broker.Core.Operations.BrokerOperationOptions defaults)
        {
            defaults.MinimumFailureDuration = minimumFailureDuration ?? TimeSpan.Zero;
            defaults.AnswerHashIterations = AnswerHashIterations;
            defaults.MaxAnswerCost = MaxAnswerCost;
            // No measuring: failed answer checks wait only for the floor, on the test's clock.
            defaults.AnswerCheckTimePerMillionIterations = TimeSpan.Zero;
            options?.Invoke(defaults);
        }

        if (policyFile is null)
        {
            var configuration = new ConfigurationBuilder().AddInMemoryCollection(policy ?? new Dictionary<string, string?>()).Build();
            collection.AddShipBrokerCore(configuration, Configure);
        }
        else
        {
            collection.AddShipBrokerCore(policyFile, Configure);
        }

        if (policies is not null)
        {
            var document = (BrokerPolicyDocument)collection.Single(service => service.ServiceType == typeof(BrokerPolicyDocument)).ImplementationInstance!;
            policies(collection, document.Configuration);
        }

        var provider = collection.BuildServiceProvider();
        built?.Invoke(provider);
        return provider.GetRequiredService<IBrokerRequestHandler>();
    }

    /// <summary>Sends one request the way the portal does, issued now and valid for 30 seconds.</summary>
    public static Task<BrokerResponse> SendAsync(this IBrokerRequestHandler broker, TimeProvider time, string operation, object? payload)
    {
        var now = time.GetUtcNow();
        var element = payload is null ? (JsonElement?)null : JsonSerializer.SerializeToElement(payload, ChannelProtocol.JsonOptions);
        return broker.HandleAsync(new BrokerRequest(Guid.NewGuid(), operation, now, now.AddSeconds(30), element), TestContext.Current.CancellationToken);
    }

    /// <summary>
    /// Runs a request the broker must refuse because the policy it started with breaks a section's rules (the host turns the
    /// exception into a failed request, event 2006).
    /// </summary>
    public static async Task<InvalidOperationException> RefusedForBrokenRulesAsync(Func<Task> request)
    {
        var refused = await Assert.ThrowsAsync<InvalidOperationException>(request);
        Assert.Contains("break their rules", refused.Message, StringComparison.Ordinal);
        return refused;
    }

    /// <summary>Signs in with the right password and returns the session the portal would keep.</summary>
    public static async Task<SessionRequest> SignInAsync(this IBrokerRequestHandler broker, TimeProvider time, string username = "jordan.langley")
    {
        var response = await broker.SendAsync(time, BrokerOperations.SignInWithPassword, new PasswordSignInRequest(username, FakeDirectory.Password, PortalSession));
        Assert.True(response.Success, response.ErrorMessage);
        return new SessionRequest(response.PayloadAs<SignInResult>()!.Ticket, PortalSession);
    }
}
