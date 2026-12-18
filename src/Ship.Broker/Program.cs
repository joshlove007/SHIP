using Microsoft.Extensions.Logging.EventLog;
using Microsoft.Extensions.Options;
using Ship.Broker;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Profile;
using Ship.Broker.Core.Recovery;
using Ship.Broker.Core.Registration;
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

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<ReplayGuard>();
builder.Services.AddSingleton<ActiveDirectory>();
builder.Services.AddSingleton<IAccountDirectory>(services => services.GetRequiredService<ActiveDirectory>());
builder.Services.AddSingleton<IRegistrationDirectory>(services => services.GetRequiredService<ActiveDirectory>());
builder.Services.AddSingleton<IProfileDirectory>(services => services.GetRequiredService<ActiveDirectory>());
builder.Services.AddSingleton<IAdminDirectory>(services => services.GetRequiredService<ActiveDirectory>());
// Broker policy (registration OU, admin group, ...) lives in the locked-down settings folder, next to broker.json.
var policy = new ConfigurationBuilder()
    .AddJsonFile(Path.Combine(BrokerDataDirectory.Path, "policy.json"), optional: true, reloadOnChange: false)
    .Build();
builder.Services.AddSingleton<IRecoveryDirectory>(services => services.GetRequiredService<ActiveDirectory>());
builder.Services.Configure<MailSettings>(policy.GetSection(MailSettings.SectionName));
builder.Services.AddSingleton<IBrokerMailer>(services => new SmtpBrokerMailer(services.GetRequiredService<IOptions<MailSettings>>()));
builder.Services.AddShipBrokerCore(policy);
builder.Services.AddSingleton<BrokerChannelClient>();
builder.Services.AddHostedService<BrokerService>();

await builder.Build().RunAsync();
return 0;
