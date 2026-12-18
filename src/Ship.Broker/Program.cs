using Microsoft.Extensions.Logging.EventLog;
using Ship.Broker;
using Ship.Broker.Core;
using Ship.Broker.Core.Registration;
using Ship.Channel;

switch (args)
{
    case ["enroll", var token]:
        return await EnrollCommand.RunAsync(token);
    case ["enroll", ..] or ["help" or "--help" or "-h" or "/?", ..]:
        Console.WriteLine("Usage:");
        Console.WriteLine("  ship-broker enroll <token>   Pair with a SHIP portal (copy the command from its setup page)");
        Console.WriteLine("  ship-broker                  Run the broker (normally started as the 'SHIP Broker' Windows service)");
        return args is ["enroll", ..] ? 1 : 0;
}

EventLogSource.EnsureRegistered();
var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "SHIP Broker");
// Sign-ins and refusals are an audit trail: send SHIP's information-level events to the Application log too.
builder.Services.Configure<EventLogSettings>(settings => settings.SourceName = EventLogSource.Name);
builder.Logging.AddFilter<EventLogLoggerProvider>("Ship", LogLevel.Information);

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<ReplayGuard>();
builder.Services.AddSingleton<ActiveDirectory>();
builder.Services.AddSingleton<IAccountDirectory>(services => services.GetRequiredService<ActiveDirectory>());
builder.Services.AddSingleton<IRegistrationDirectory>(services => services.GetRequiredService<ActiveDirectory>());
// Broker policy (registration OU, admin group, ...) lives in the locked-down settings folder, next to broker.json.
var policy = new ConfigurationBuilder()
    .AddJsonFile(Path.Combine(BrokerDataDirectory.Path, "policy.json"), optional: true, reloadOnChange: false)
    .Build();
builder.Services.AddShipBrokerCore(policy);
builder.Services.AddSingleton<BrokerChannelClient>();
builder.Services.AddHostedService<BrokerService>();

await builder.Build().RunAsync();
return 0;