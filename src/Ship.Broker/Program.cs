using Ship.Broker;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "SHIP Broker");
builder.Services.AddHostedService<BrokerService>();

var host = builder.Build();
host.Run();