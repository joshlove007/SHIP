using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using MudBlazor.Services;
using Ship.Portal.AppTiles;
using Ship.Portal.Auth;
using Ship.Portal.BotCheck;
using Ship.Portal.Broker;
using Ship.Portal.Components;
using Ship.Portal.Components.Layout;
using Ship.Portal.DirectLdap;
using Ship.Portal.Embedding;
using Ship.Portal.History;
using Ship.Portal.Metrics;
using Ship.Portal.Oidc;
using Ship.Portal.Hosting;
using Ship.Portal.Hygiene;
using Ship.Portal.ImportExport;
using Ship.Portal.People;
using Ship.Portal.Profile;
using Ship.Portal.Pwa;
using Ship.Portal.Queries;
using Ship.Portal.RemoteInstall;
using Ship.Portal.Settings;

// The runtime image has no shell or curl, so Docker's HEALTHCHECK runs the app itself in probe mode.
if (args is ["--healthcheck", ..])
{
    var port = Environment.GetEnvironmentVariable("Ship__Hosting__HttpPort") ?? "8080";
    return await HealthProbe.RunAsync(args.Length > 1 ? args[1] : $"http://127.0.0.1:{port}/healthz");
}

var builder = WebApplication.CreateBuilder(args);

// Release images carry the matching broker's version and hashes next to the app (see BrokerRelease).
builder.Configuration.AddJsonFile(Path.Combine(AppContext.BaseDirectory, BrokerRelease.FileName), optional: true, reloadOnChange: false);

var hosting = new PortalHostingOptions();
builder.Configuration.GetSection(PortalHostingOptions.SectionName).Bind(hosting);
var channel = new BrokerChannelOptions();
builder.Configuration.GetSection(BrokerChannelOptions.SectionName).Bind(channel);

builder.Services.Configure<ForwardedHeadersOptions>(hosting.ConfigureForwardedHeaders);

// Only an explicit TrustedProxyNetworks lets SHIP vouch for a browser's address in admin checks (see ProxyTrust).
var proxyTrust = new ProxyTrust(hosting);
builder.Services.AddSingleton(proxyTrust);

builder.Services.AddDataProtection()
    .SetApplicationName("SHIP")
    .PersistKeysToFileSystem(PrivateDirectory.Ensure(Path.Combine(hosting.GetDataPath(builder.Environment.ContentRootPath), "keys")));

builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();
// SHIP sets CSP and X-Frame-Options itself (see SecurityHeaders) so framing can be allowed for configured origins.
builder.Services.AddAntiforgery(options => options.SuppressXFrameOptionsHeader = true);
builder.Services.AddMudServices();
builder.Services.AddHealthChecks();
builder.AddShipMetrics();
builder.AddShipBrokerChannel(hosting, channel);
builder.AddShipDirectLdap(hosting);
builder.Services.AddSingleton(services => new EnrolledAuthenticators(
    hosting.GetDataPath(builder.Environment.ContentRootPath), services.GetRequiredService<ILogger<EnrolledAuthenticators>>()));
builder.AddShipAuthentication(hosting.GetDataPath(builder.Environment.ContentRootPath));
builder.AddShipBotCheck(hosting.GetDataPath(builder.Environment.ContentRootPath));
builder.AddShipEntraSignIn(hosting);
builder.AddShipRegistration();
builder.Services.AddSingleton<RecoveryClient>();
builder.AddShipProfileEditing();
builder.Services.AddScoped<QuestionsClient>();
builder.Services.AddSingleton<PushChannelClient>();
builder.Services.AddSingleton<AdminCapabilitiesCache>();
builder.Services.AddSingleton(new Ship.Portal.Favorites.AdvancedView(hosting.GetDataPath(builder.Environment.ContentRootPath)));
builder.Services.AddSingleton(services => new Ship.Portal.Preferences.LayoutPreferences(
    hosting.GetDataPath(builder.Environment.ContentRootPath), services.GetRequiredService<ILogger<Ship.Portal.Preferences.LayoutPreferences>>()));
builder.Services.AddSingleton(services => new Ship.Portal.Favorites.AdminPins(
    hosting.GetDataPath(builder.Environment.ContentRootPath), services.GetRequiredService<ILogger<Ship.Portal.Favorites.AdminPins>>()));
builder.Services.AddScoped<DockChanges>();
builder.Services.AddSingleton(services => new Ship.Portal.Preferences.GridColumns(
    hosting.GetDataPath(builder.Environment.ContentRootPath), services.GetRequiredService<ILogger<Ship.Portal.Preferences.GridColumns>>()));
builder.Services.AddSingleton<Ship.Portal.Components.Admin.OverviewCache>();
builder.Services.AddScoped<Ship.Portal.Components.Admin.OverviewReader>();
builder.Services.AddScoped<AdminClient>();
builder.Services.AddSingleton<HelpdeskCapabilitiesCache>();
builder.Services.AddScoped<HelpdeskClient>();
builder.Services.AddScoped<PaletteSearch>();
builder.Services.AddScoped<FamilyClient>();
builder.Services.AddScoped<Ship.Portal.Components.Admin.DirectoryChanges>();
builder.Services.AddScoped<Ship.Portal.Components.Admin.AdminShell>();
builder.Services.AddSingleton<Ship.Portal.Components.Admin.WizardDrafts>();
builder.AddShipSettings(hosting.GetDataPath(builder.Environment.ContentRootPath));
builder.AddShipDock(hosting);
builder.AddShipOidc(hosting);
builder.AddShipPeople();
builder.AddShipAppTiles(hosting.GetDataPath(builder.Environment.ContentRootPath));
builder.AddShipQueries();
builder.AddShipImportExport();
builder.AddShipHistory();
builder.AddShipHygiene();
builder.AddShipRemoteInstall();
builder.Services.AddSingleton<Ship.Portal.Discovery.IDomainControllerProbe, Ship.Portal.Discovery.NetworkDomainControllerProbe>();
builder.Services.AddSingleton<Ship.Portal.Discovery.DomainControllerFinder>();

builder.Services.AddShipPackageAssetCompression();

var app = builder.Build();

// Created now rather than on first use so the setup code is in the log before anyone opens /setup.
_ = app.Services.GetRequiredService<SetupCodeService>();
ContainerTimeZone.Report(app.Services.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(ContainerTimeZone)), Environment.GetEnvironmentVariable("TZ"));

app.UseShipChannelPortIsolation(channel);
proxyTrust.UsePeerCapture(app, app.Services.GetRequiredService<ILoggerFactory>().CreateLogger<ProxyTrust>());
app.UseForwardedHeaders();
// Every cookie SHIP sets is Secure over https (behind the proxy too, from X-Forwarded-Proto or an https PublicUrl's host) and at least SameSite=Lax.
// Secure session and sign-in cookies carry the __Host- prefix, taken off again on the way in (HostCookies).
app.UseCookiePolicy(hosting.GetCookiePolicy());
app.UseShipHostCookies(hosting);
app.UseShipHostRedirects(hosting);
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
    app.UseHsts();
}

app.UseShipSecurityHeaders();
app.UseShipPackageAssetCompression();
// "Always open SHIP inside" the portal: before authorization, so signed-out visitors go to the portal too.
app.UseShipOpenInPortal(hosting);
app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);
app.UseAuthentication();
app.UseAuthorization();
app.UseShipSilentSignIn();
app.UseShipRecoverySetup();
app.UseAntiforgery();
app.UseWebSockets(new WebSocketOptions { KeepAliveInterval = TimeSpan.FromSeconds(30), KeepAliveTimeout = TimeSpan.FromSeconds(30) });

app.MapShipHealth();
app.MapShipMetrics();
app.MapShipBrokerChannel();
app.MapShipAuthentication();
app.MapShipBotCheck();
app.MapShipEntraSignIn();
app.MapShipRecoverySetup();
app.MapShipProfilePhoto();
app.MapShipProfileEditing();
app.MapShipBranding();
app.MapShipDock();
app.MapShipOidc();
app.MapShipPwmImport();
app.MapShipSettingsExport();
app.MapShipPeople();
app.MapShipAppTiles();
app.MapShipQueries();
app.MapShipImportExport();
app.MapShipHistory();
app.MapShipHygiene();
app.MapShipTheme();
Ship.Portal.Preferences.LayoutPreferences.Map(app);
app.MapShipPwa();
app.MapStaticAssets();
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode(options => options.ContentSecurityFrameAncestorsPolicy = null);

await app.RunAsync();
return 0;
