using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Mvc;
using Ship.Channel;
using Ship.Core.Dock;
using Ship.Portal.Broker;
using Ship.Portal.Hosting;
using Ship.Portal.Settings;

namespace Ship.Portal.Embedding;

/// <summary>
/// SHIP's side of the Dock protocol on the server: the public manifest, the answer to a host's pairing request, the end of a
/// sign-in opened in a popup from a frame, and whether a page request is for a host's frame.
/// </summary>
internal static partial class DockEndpoints
{
    [System.Text.RegularExpressions.GeneratedRegex("\\A[0-9A-Za-z.+-]{1,32}\\z")]
    private static partial System.Text.RegularExpressions.Regex VersionPattern();

    /// <summary>A stable id for the app (informative).</summary>
    public const string AppId = "io.github.joshlove007.ship";

    public const int SearchMaxResults = 15;
    public const int SearchTimeoutMs = 500;

    public static void AddShipDock(this WebApplicationBuilder builder, PortalHostingOptions hosting)
    {
        builder.Services.AddSingleton<DockHosts>();
        builder.Services.AddSingleton<HostTabs>();
        builder.Services.AddScoped<WelcomeTab>();
        builder.Services.AddHostedService<DockHostsKeeper>();
        builder.Services.AddSingleton(services => new FrameAncestors(hosting, services.GetRequiredService<DockHosts>()));
        builder.Services.AddScoped<DockPairing>();
        builder.Services.AddSingleton<DockStatusLimiter>();
        builder.Services.AddScoped<FrameHost>();
        builder.Services.AddScoped<FramedStepUp>();
        builder.Services.AddSingleton<FramedConfirmations>();
        builder.Services.AddScoped<InlineConfirm>();
        builder.Services.AddScoped<ConfirmOnRefusal>();
        builder.Services.AddScoped<Microsoft.AspNetCore.Components.Server.Circuits.CircuitHandler>(services => services.GetRequiredService<ConfirmOnRefusal>());
        builder.Services.AddScoped(services =>
        {
            var host = services.GetRequiredService<FrameHost>();
            return new FrameGuard(
                services.GetRequiredService<TimeProvider>(), host.StillAsync, services.GetRequiredService<Microsoft.AspNetCore.Components.NavigationManager>());
        });
        builder.Services.AddScoped<Microsoft.AspNetCore.Components.Server.Circuits.CircuitHandler>(services => services.GetRequiredService<FrameGuard>());
        builder.Services.AddScoped<FramedAuditor>();
        builder.Services.AddScoped<DockSurfaceContext>();
        builder.Services.AddScoped<SurfaceUserRead>();
        builder.Services.AddScoped<ISettingsPanel, DockSettingsPanel>();
    }

    public static void MapShipDock(this WebApplication app)
    {
        app.MapGet(DockProtocol.ManifestPath, Manifest);
        app.MapPost(DockRoutes.PairingAnswerPath, AnswerAsync);
        app.MapGet(DockRoutes.PopupDonePath, PopupDone);
        app.MapDockStatus();
    }

    /// <summary>Whether this page request is for a frame SHIP lets a host show, so it renders without its own top bar.</summary>
    public static bool IsFramed(HttpRequest request, FrameAncestors ancestors)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(ancestors);
        return ancestors.AllowsFraming && FramePaths.IsNested(request);
    }

    /// <summary>SHIP's release version for the manifest and hello: the version alone, never build or commit details; null when unknown.</summary>
    public static string? AppVersion { get; } =
        typeof(DockEndpoints).Assembly.GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .OfType<System.Reflection.AssemblyInformationalVersionAttribute>().FirstOrDefault()?.InformationalVersion.Split('+')[0] is { } version &&
        VersionPattern().IsMatch(version)
            ? version
            : null;

    /// <summary>The manifest's icons (also what a host's page may load from SHIP: Cross-Origin-Resource-Policy same-site).</summary>
    public static readonly IReadOnlyList<string> IconPaths = ["/dock/icon.svg", "/dock/icon-192.png"];

    /// <summary>
    /// The manifest (§11, OwnWaters-Dock example-dock-app.json): static, public and the same for everyone, describing what SHIP can
    /// offer, never who may use it. Only the name (Settings, General) and the release version depend on the installation.
    /// </summary>
    /// <param name="siteName">The site's name (Settings, General).</param>
    /// <param name="usersOnly">
    /// The portal's direct LDAP mode, whose console is users only: the group surface and every manage link but the user one are left out.
    /// </param>
    public static JsonObject BuildManifest(string siteName, bool usersOnly = false)
    {
        static JsonObject Section(string id, string label, string path, string requires) =>
            new() { ["id"] = id, ["label"] = label, ["path"] = path, ["requires"] = requires };

        static JsonArray Strings(IEnumerable<string> values) => new([.. values.Select(value => (JsonNode)JsonValue.Create(value))]);

        var name = DockPairingRequest.Clean(siteName) is { Length: > 0 } clean ? clean : PortalBranding.DefaultSiteName;
        var manifest = new JsonObject
        {
            ["manifestVersion"] = DockProtocol.ManifestVersion,
            ["supportedVersions"] = new JsonArray([.. DockProtocol.SupportedVersions.Select(version => (JsonNode)JsonValue.Create(version))]),
            ["id"] = AppId,
            ["name"] = name,
        };
        if (AppVersion is { } appVersion)
        {
            manifest["version"] = appVersion;
        }

        manifest["description"] = "Self-service passwords, profile and recovery, and Active Directory administration.";
        manifest["icons"] = new JsonArray(
            new JsonObject { ["src"] = IconPaths[0], ["sizes"] = "any", ["type"] = "image/svg+xml" },
            new JsonObject { ["src"] = IconPaths[1], ["sizes"] = "192x192", ["type"] = "image/png" });
        manifest["embed"] = new JsonObject
        {
            ["url"] = "/",
            ["sameSiteRequired"] = true,
            ["permissions"] = Strings([DockProtocol.Permissions.ClipboardWrite]),
            ["sandbox"] = Strings([DockProtocol.Sandbox.AllowDownloads, DockProtocol.Sandbox.AllowModals]),
            // Dock 1.2 §13.7: SHIP is never docked through a host's own gate (absent means the same; said out loud).
            ["hostGate"] = "refused",
        };
        manifest["capabilities"] = Strings(DockProtocol.Capabilities.All);
        manifest["sections"] = new JsonArray(
            Section("me", "My profile", "/me", DockProtocol.Requires.SignedIn),
            Section("family", "My family", "/family", DockProtocol.Requires.SignedIn),
            Section("people", "People", "/people", DockProtocol.Requires.SignedIn),
            Section("helpdesk", "Helpdesk", "/helpdesk", DockProtocol.Requires.Helpdesk),
            Section("admin", "Admin", "/admin", DockProtocol.Requires.Admin),
            Section("settings", "Settings", "/settings", DockProtocol.Requires.Admin));
        manifest["links"] = new JsonArray(
            new JsonObject { ["rel"] = DockProtocol.LinkRelations.Account, ["path"] = "/me", ["label"] = "My profile" },
            new JsonObject { ["rel"] = DockProtocol.LinkRelations.Password, ["path"] = "/password", ["label"] = "Change password" },
            new JsonObject { ["rel"] = DockProtocol.LinkRelations.SignIn, ["path"] = Auth.ShipAuthentication.SignInPath, ["label"] = "Sign in" });
        manifest["search"] = new JsonObject
        {
            ["maxResults"] = SearchMaxResults,
            ["timeoutMs"] = SearchTimeoutMs,
            ["minQueryLength"] = Components.Layout.PaletteCatalog.MinSearchLength,
        };
        manifest["surfaces"] = new JsonObject
        {
            [DockProtocol.SurfaceNames.AccountProfile] = new JsonObject { ["path"] = DockRoutes.SurfacePath(DockProtocol.SurfaceNames.AccountProfile), ["minHeight"] = 160 },
            [DockProtocol.SurfaceNames.AccountSecurity] = new JsonObject { ["path"] = DockRoutes.SurfacePath(DockProtocol.SurfaceNames.AccountSecurity), ["minHeight"] = 160 },
            [DockProtocol.SurfaceNames.AdminUser] = new JsonObject
            {
                ["path"] = DockRoutes.SurfacePath(DockProtocol.SurfaceNames.AdminUser),
                ["minHeight"] = 200,
                ["subjects"] = Strings([DockProtocol.SubjectKinds.User]),
            },
            [DockProtocol.SurfaceNames.AdminGroup] = new JsonObject
            {
                ["path"] = DockRoutes.SurfacePath(DockProtocol.SurfaceNames.AdminGroup),
                ["minHeight"] = 200,
                ["subjects"] = Strings([DockProtocol.SubjectKinds.Group]),
            },
        };
        // Dock 1.4 §11.5: links only. Each page authorizes whoever arrives and changes nothing by being opened.
        manifest["manage"] = new JsonObject
        {
            [DockProtocol.ManageNames.User] = $"/admin/users/{DockProtocol.ManageNames.IdPlaceholder}",
            [DockProtocol.ManageNames.Group] = $"/admin/objects/{DockProtocol.ManageNames.IdPlaceholder}",
            [DockProtocol.ManageNames.NewUser] = Components.Admin.AdminCreateUi.Href(Channel.AdminNewObjectKind.User),
            [DockProtocol.ManageNames.NewGroup] = Components.Admin.AdminCreateUi.Href(Channel.AdminNewObjectKind.Group),
            [DockProtocol.ManageNames.ConnectApp] = Components.Admin.AdminShell.ConnectApp.Href,
        };
        if (usersOnly)
        {
            manifest["surfaces"]!.AsObject().Remove(DockProtocol.SurfaceNames.AdminGroup);
            foreach (var link in new[] { DockProtocol.ManageNames.Group, DockProtocol.ManageNames.NewUser, DockProtocol.ManageNames.NewGroup, DockProtocol.ManageNames.ConnectApp })
            {
                manifest["manage"]!.AsObject().Remove(link);
            }
        }

        manifest["status"] = new JsonObject { ["path"] = DockStatusEndpoints.Path };
        manifest["pairing"] = new JsonObject { ["url"] = DockRoutes.PairingPath };
        manifest["homepage"] = "https://github.com/joshlove007/SHIP";
        return manifest;
    }
    private static IResult Manifest(HttpContext context, BrandingStore branding, BrokerHub broker)
    {
        var headers = context.Response.Headers;
        headers.CacheControl = "max-age=300";
        headers.AccessControlAllowOrigin = "*";
        return Results.Text(BuildManifest(branding.Current.SiteName, broker.Status.IsDirectLdap).ToJsonString(), "application/json; charset=utf-8");
    }

    private static async Task<IResult> AnswerAsync(
        [FromForm(Name = DockProtocol.Pairing.Marker)] string? marker,
        [FromForm(Name = DockProtocol.Pairing.HostOrigin)] string? origin,
        [FromForm(Name = DockProtocol.Pairing.HostName)] string? name,
        [FromForm(Name = DockProtocol.Pairing.ReturnUri)] string? returnUri,
        [FromForm(Name = DockProtocol.Pairing.State)] string? state,
        [FromForm(Name = DockProtocol.Pairing.Capabilities)] string? capabilities,
        [FromForm(Name = DockProtocol.Pairing.Surfaces)] string? surfaces,
        [FromForm(Name = DockRoutes.PermissionsParameter)] string? permissions,
        [FromForm(Name = DockRoutes.DecisionField)] string? decision,
        [FromForm(Name = DockRoutes.ConsoleField)] string? console,
        [FromForm(Name = DockRoutes.AccountField)] string? accountField,
        [FromForm(Name = DockRoutes.FullAppField)] string? fullAppField,
        [FromForm(Name = DockRoutes.FullAppOfferedField)] string? fullAppOffered,
        [FromForm(Name = DockRoutes.DirectoryField)] string? directory,
        [FromForm(Name = DockRoutes.OpenInsideField)] string? openInsideField,
        [FromForm(Name = DockRoutes.TabField)] string? tabField,
        HttpContext context,
        AdminClient admin,
        DockPairing pairing,
        FrameAncestors ancestors,
        BrandingStore branding,
        ILogger<DockPairing> logger)
    {
        // The page can't be framed; an answer posted from a frame is refused too.
        if (FramePaths.IsNested(context.Request) ||
            DockPairingRequest.Read(marker, origin, name, returnUri, state, capabilities, out _) is not { } read)
        {
            return Results.BadRequest();
        }

        // The permissions the portal offered only shape the page; carried so a trip back to it (sign in again) keeps them.
        var request = (read with { Permissions = DockPairingRequest.ReadPermissions(permissions) }).WithSurfaces(surfaces);

        if (context.User.Identity?.IsAuthenticated != true)
        {
            return Results.LocalRedirect($"{Auth.ShipAuthentication.SignInPath}?returnUrl={Uri.EscapeDataString(request.PagePath)}");
        }

        var account = context.User.Identity.Name ?? "someone";
        switch (decision)
        {
            case DockRoutes.Deny:
                LogDeclined(logger, account, request.Origin);
                return SeeOther(request.ReturnWith(DockProtocol.Pairing.Denied));
            case DockRoutes.Allow:
                break;
            default:
                return Results.BadRequest();
        }

        // Only what was asked for and ticked; anything else in the form is ignored.
        var ticked = context.Request.Form[DockRoutes.ApproveField].Select(value => value ?? string.Empty).ToHashSet(StringComparer.Ordinal);
        IReadOnlyList<string> approved = [.. request.Capabilities.Where(ticked.Contains)];
        // Surfaces count only with the surfaces capability approved, and only the ones the host asked for and the admin ticked;
        // admin.user and admin.group only with the admin console allowed too (SHIP never serves them to a host without the console).
        var tickedSurfaces = context.Request.Form[DockRoutes.SurfaceField].Select(value => value ?? string.Empty).ToHashSet(StringComparer.Ordinal);
        var allowConsole = console == "on";
        IReadOnlyList<string> approvedSurfaces = approved.Contains(DockProtocol.Capabilities.Surfaces)
            ? [.. request.Surfaces.Where(tickedSurfaces.Contains)
                .Where(surface => (allowConsole && ancestors.Scope == FrameScope.All) || !DockProtocol.SurfaceNames.NeedsConsole(surface))]
            : [];
        // The directory only with the console where it can show (FramedBar.Search), so nothing is stored that the page didn't promise.
        var directorySearch = directory == "on" && approved.Contains(DockProtocol.Capabilities.Search) && allowConsole && ancestors.Scope == FrameScope.All;
        var accountPages = accountField == "on";
        bool? fullApp = fullAppOffered == "on" ? fullAppField == "on" : null;
        var openInside = openInsideField == "on";
        var tab = DockTab.Normalize(tabField) is { Length: > 0 } typed ? typed : DockTab.Default;
        if (!DockTab.IsValid(tab))
        {
            // The page's own input refuses it; nothing is saved from a form that says otherwise.
            if (openInside)
            {
                return Results.LocalRedirect(request.PagePath);
            }

            tab = DockTab.Default;
        }

        // Asked of the broker now, never from a cache: an admin, with a new step-up for this change (Dock 1.6 §12.2), from an
        // allowed network. The page says why when it isn't (and offers to sign in again when that's what's missing).
        var (allowed, errorCode) = await admin.AuthorizeChangeAsync(context.User, context.RequestAborted, alwaysAsks: true, fresh: true, hostTrust: true);
        if (!allowed)
        {
            LogRefused(logger, request.Origin, account, errorCode ?? BrokerErrorCodes.BrokerError);
            return Results.LocalRedirect(request.PagePath);
        }

        var outcome = await pairing.PairAsync(
            context.User, request, approved, approvedSurfaces, directorySearch, allowConsole, accountPages, openInside, tab, context.RequestAborted, fullApp);
        if (!outcome.Saved)
        {
            LogRefused(logger, request.Origin, account, outcome.Problem ?? outcome.ErrorCode ?? BrokerErrorCodes.BrokerError);
            return outcome.ErrorCode is AdminErrorCodes.ReauthenticationRequired or BrokerErrorCodes.InvalidSession or AdminErrorCodes.NotAdmin
                ? Results.LocalRedirect(request.PagePath)
                : SeeOther(request.ReturnWith(DockProtocol.Pairing.Error));
        }

        // The first portal paired becomes the "Back to …" link too; one an admin already chose stays.
        // Only an address the link may use (never loopback, for example a test host on the same machine); the pairing stands either way.
        if (branding.Current.HomePortalUrl is null && BrandingStore.HomePortalProblem(request.Origin + "/", request.Name) is null)
        {
            branding.SaveHomePortal(request.Origin + "/", request.Name.Length > 0 ? request.Name : null);
        }

        LogPaired(logger, account, request.Origin, request.DisplayName, approved.Count == 0 ? "none" : string.Join(' ', approved),
            approvedSurfaces.Count == 0 ? "none" : string.Join(' ', approvedSurfaces), directorySearch ? "pages and directory" : "pages", allowConsole, accountPages, outcome.FullApp);
        LogOpenInsideChanges(logger, account, outcome.OpenInside);
        return SeeOther(request.ReturnWith(DockProtocol.Pairing.Allowed, approved, approvedSurfaces, outcome.FullApp && ancestors.Scope == FrameScope.All));
    }

    // A tiny page of its own (no layout, no live connection): frame.js tells the frame that opened this popup, then closes it.
    private static IResult PopupDone(HttpContext context)
    {
        context.Response.Headers.CacheControl = "no-store";
        return Results.Content(
            """
            <!DOCTYPE html>
            <html lang="en">
            <head>
                <meta charset="utf-8" />
                <meta name="viewport" content="width=device-width, initial-scale=1.0" />
                <meta name="color-scheme" content="light dark" />
                <title>Signed in</title>
            </head>
            <body>
                <p data-ship-popup-done="signin">You're signed in. This window closes by itself. If it stays open, close it and go back to the page you came from.</p>
                <script src="/js/frame.js"></script>
            </body>
            </html>
            """,
            "text/html; charset=utf-8");
    }

    private static SeeOtherResult SeeOther(string location) => new(location);

    private sealed class SeeOtherResult(string location) : IResult
    {
        public Task ExecuteAsync(HttpContext httpContext)
        {
            httpContext.Response.StatusCode = StatusCodes.Status303SeeOther;
            httpContext.Response.Headers.Location = location;
            return Task.CompletedTask;
        }
    }

    [LoggerMessage(EventId = 8021, Level = LogLevel.Information, Message = "{Admin} paired {Origin} ({Name}) as a Dock host: capabilities {Capabilities}, surfaces {Surfaces}, search covers {Search}, admin console {Console}, account and password pages {AccountPages}, everything works inside it {FullApp}.")]
    private static partial void LogPaired(ILogger logger, string admin, string origin, string name, string capabilities, string surfaces, string search, bool console, bool accountPages, bool fullApp);

    /// <summary>An admin let a paired Dock host show the account and password pages (in Settings, Docking).</summary>
    [LoggerMessage(EventId = 8026, Level = LogLevel.Information, Message = "{Admin} allowed account and password pages in the Dock host {Origin}: sign-in and password pages can show inside it, and with the admin console allowed too, password resets for others and most Settings.")]
    public static partial void LogAccountPagesAllowed(ILogger logger, string admin, string origin);

    /// <summary>An admin stopped a Dock host showing the account and password pages (in Settings, Docking).</summary>
    [LoggerMessage(EventId = 8027, Level = LogLevel.Information, Message = "{Admin} stopped account and password pages in the Dock host {Origin}: they open in SHIP's own window again.")]
    public static partial void LogAccountPagesStopped(ILogger logger, string admin, string origin);

    [LoggerMessage(EventId = 8033, Level = LogLevel.Information, Message = "{Admin} turned on \"Everything works inside the portal\" for the Dock host {Origin}: with the console and account pages allowed, every page and action of SHIP works inside it.")]
    public static partial void LogFullAppOn(ILogger logger, string admin, string origin);

    [LoggerMessage(EventId = 8034, Level = LogLevel.Information, Message = "{Admin} turned off \"Everything works inside the portal\" for the Dock host {Origin}: trust settings, secrets, deleting, bulk changes and imports open in SHIP's own window again.")]
    public static partial void LogFullAppOff(ILogger logger, string admin, string origin);

    [LoggerMessage(EventId = 8035, Level = LogLevel.Information, Message = "{Admin} turned on \"Show the security phrase inside the portal\" for the Dock host {Origin}.")]
    public static partial void LogSecurityPhraseShown(ILogger logger, string admin, string origin);

    [LoggerMessage(EventId = 8036, Level = LogLevel.Information, Message = "{Admin} turned off \"Show the security phrase inside the portal\" for the Dock host {Origin}: SHIP shows no banner naming the portal or the phrase there.")]
    public static partial void LogSecurityPhraseHidden(ILogger logger, string admin, string origin);

    /// <summary>Records each change to "Always open SHIP inside" a paired portal, however it was made.</summary>
    public static void LogOpenInsideChanges(ILogger logger, string admin, IReadOnlyList<(string Origin, string? Tab)> changes)
    {
        foreach (var (origin, tab) in changes)
        {
            if (tab is null)
            {
                LogOpenInsideStopped(logger, admin, origin);
            }
            else
            {
                LogOpenInsideOn(logger, admin, origin, tab);
            }
        }
    }

    [LoggerMessage(EventId = 8031, Level = LogLevel.Information, Message = "{Admin} set SHIP to always open inside the Dock host {Origin}, at its tab {Tab}.")]
    private static partial void LogOpenInsideOn(ILogger logger, string admin, string origin, string tab);

    [LoggerMessage(EventId = 8032, Level = LogLevel.Information, Message = "{Admin} stopped SHIP always opening inside the Dock host {Origin}.")]
    private static partial void LogOpenInsideStopped(ILogger logger, string admin, string origin);

    /// <summary>An admin unpaired a Dock host in Settings.</summary>
    [LoggerMessage(EventId = 8022, Level = LogLevel.Information, Message = "{Admin} unpaired {Origin} as a Dock host: its Dock pairing and capabilities are removed.")]
    public static partial void LogUnpaired(ILogger logger, string admin, string origin);

    [LoggerMessage(EventId = 8023, Level = LogLevel.Information, Message = "{Account} declined to pair {Origin} as a Dock host.")]
    private static partial void LogDeclined(ILogger logger, string account, string origin);

    [LoggerMessage(EventId = 8024, Level = LogLevel.Warning, Message = "Pairing {Origin} as a Dock host refused for {Account}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string origin, string account, string reason);
}
