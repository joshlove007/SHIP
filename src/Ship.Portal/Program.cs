using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using MudBlazor.Services;
using Ship.Portal.Components;
using Ship.Portal.Hosting;

// The runtime image has no shell or curl, so Docker's HEALTHCHECK runs the app itself in probe mode.
if (args is ["--healthcheck", ..])
{
    return await HealthProbe.RunAsync(args.Length > 1 ? args[1] : "http://127.0.0.1:8080/healthz");
}

var builder = WebApplication.CreateBuilder(args);

var hosting = new PortalHostingOptions();
builder.Configuration.GetSection(PortalHostingOptions.SectionName).Bind(hosting);

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    // Behind a TLS-terminating reverse proxy (for example the Synology login portal) the app has to trust
    // X-Forwarded-Proto so redirects and cookies use https, but only from the proxy's network.
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost;
    options.KnownIPNetworks.Clear();
    options.KnownProxies.Clear();
    foreach (var network in hosting.GetTrustedProxyNetworks())
    {
        options.KnownIPNetworks.Add(network);
    }
});

builder.Services.AddDataProtection()
    .SetApplicationName("SHIP")
    .PersistKeysToFileSystem(PrivateDirectory.Ensure(Path.Combine(hosting.GetDataPath(builder.Environment.ContentRootPath), "keys")));

builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();
// SHIP sets CSP and X-Frame-Options itself (see SecurityHeaders) so framing can be allowed for configured origins.
builder.Services.AddAntiforgery(options => options.SuppressXFrameOptionsHeader = true);
builder.Services.AddMudServices();
builder.Services.AddHealthChecks();

var app = builder.Build();

app.UseForwardedHeaders();
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
    app.UseHsts();
}

app.UseShipSecurityHeaders(hosting);
app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);
app.UseAntiforgery();

app.MapHealthChecks("/healthz");
app.MapStaticAssets();
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode(options => options.ContentSecurityFrameAncestorsPolicy = null);

await app.RunAsync();
return 0;
