using Microsoft.Extensions.Logging.EventLog;
using Ship.Broker;
using Ship.Broker.Core;
using Ship.Channel;

switch (args)
{
    case ["enroll", var token]:
        return await EnrollCommand.RunAsync(token);
    case ["mail", "set-password"]:
        return await MailCommand.SetPasswordAsync();
    case ["mail", "test", var address]:
        return await MailCommand.TestAsync(address);
    case ["enroll" or "mail", ..] or ["help" or "--help" or "-h" or "/?", ..]:
        Console.WriteLine("Usage:");
        Console.WriteLine("  ship-broker enroll <token>        Pair with a SHIP portal (copy the command from its setup page)");
        Console.WriteLine("  ship-broker mail set-password     Store the SMTP password (encrypted, readable only by SYSTEM and Administrators)");
        Console.WriteLine("  ship-broker mail test <address>   Send a test message with the Mail settings from policy.json");
        Console.WriteLine("  ship-broker                       Run the broker (normally started as the 'SHIP Broker' Windows service)");
        return args is ["enroll" or "mail", ..] ? 1 : 0;
}

EventLogSource.EnsureRegistered();
var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "SHIP Broker");
// Sign-ins and refusals are an audit trail: send SHIP's information-level events to the Application log too.
builder.Services.Configure<EventLogSettings>(settings => settings.SourceName = EventLogSource.Name);
builder.Logging.AddFilter<EventLogLoggerProvider>("Ship", LogLevel.Information);

// Broker policy (registration OU, admin group, mail, ...) lives in the locked-down settings folder, next to broker.json.
// Settings saves changes to it, and edits made by hand apply as soon as the file is saved.
using var policy = new PolicyFile();
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<ReplayGuard>();
builder.Services.AddActiveDirectory();
builder.Services.AddSmtpMail();
builder.Services.AddShipBrokerCore(policy);
builder.Services.AddSingleton<BrokerChannelClient>();
builder.Services.AddHostedService<BrokerService>();

await builder.Build().RunAsync();
return 0;
