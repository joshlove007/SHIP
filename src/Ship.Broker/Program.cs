using Ship.Broker;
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

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "SHIP Broker");
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<ReplayGuard>();
builder.Services.AddSingleton<IBrokerRequestHandler, BrokerRequestHandler>();
builder.Services.AddSingleton<BrokerChannelClient>();
builder.Services.AddHostedService<BrokerService>();

await builder.Build().RunAsync();
return 0;
