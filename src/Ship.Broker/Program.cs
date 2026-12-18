using Microsoft.Extensions.Logging.EventLog;
using Ship.Broker;
using Ship.Broker.Core;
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
builder.Services.AddSingleton<IAccountDirectory, ActiveDirectory>();
builder.Services.AddSingleton<ITicketKey, EphemeralTicketKey>();
builder.Services.AddSingleton<SessionTicketService>();
builder.Services.AddSingleton<SignInThrottle>();
builder.Services.AddSingleton(new BrokerOperationOptions());
builder.Services.AddSingleton<IBrokerRequestHandler, BrokerOperationHandler>();
builder.Services.AddSingleton<BrokerChannelClient>();
builder.Services.AddHostedService<BrokerService>();

await builder.Build().RunAsync();
return 0;