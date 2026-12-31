using System.Collections.Concurrent;
using Microsoft.AspNetCore.Mvc;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Embedding;

namespace Ship.Portal.Auth;

/// <summary>
/// The stop after signing in for someone whose recovery profile asks them to set up how they'd reset a forgotten password
/// (<see cref="RecoveryOperations.SetupStatus"/>). Once no skips are left, the session is held to the pages that let them
/// set it up until the broker says it's done. It's a reminder, not an access check: a broker that can't answer stops nobody.
/// </summary>
internal sealed class RecoverySetupGate(BrokerClient broker)
{
    public const string PagePath = "/recovery-setup";
    public const string SkipPath = "/auth/recovery-setup/skip";
    public const string ConfirmPath = "/auth/recovery-setup/confirm";

    private const int MaxHeld = 5000;
    private static readonly TimeSpan CallTimeout = TimeSpan.FromSeconds(10);

    // What someone held here may still open: setting it up, their password, signing in or out, and Settings (so an admin who
    // turned this on can turn it off again; its pages have their own check).
    private static readonly string[] OpenAreas =
        [PagePath, "/me", "/password", "/signin", "/auth", "/settings", "/forgot", "/error", "/not-found"];

    private readonly ConcurrentDictionary<string, bool> _held = new(StringComparer.Ordinal);

    public static string PageFor(string returnUrl) => $"{PagePath}?returnUrl={Uri.EscapeDataString(returnUrl)}";

    public static bool IsOpen(string path) => OpenAreas.Any(area =>
        path.Equals(area, StringComparison.OrdinalIgnoreCase) || path.StartsWith(area + "/", StringComparison.OrdinalIgnoreCase));

    public bool IsHeld(string? portalSessionId) => portalSessionId is not null && _held.ContainsKey(portalSessionId);

    public Task<RecoverySetupStatus> StatusAsync(SessionRequest session, CancellationToken cancellationToken) =>
        CallAsync(RecoveryOperations.SetupStatus, session, cancellationToken);

    public async Task<RecoverySetupStatus> CallAsync(string operation, SessionRequest session, CancellationToken cancellationToken)
    {
        var result = await broker.CallAsync<RecoverySetupStatus>(operation, session, cancellationToken, CallTimeout);
        var status = result.Value ?? RecoverySetupStatus.NotAsked;
        if (status is { Due: true, SkipsLeft: 0 })
        {
            // Only a reminder, so forgetting everyone at the limit is fine: the next sign-in holds them again.
            if (_held.Count >= MaxHeld)
            {
                _held.Clear();
            }

            _held[session.PortalSessionId] = true;
        }
        else if (result.Value is not null)
        {
            _held.TryRemove(session.PortalSessionId, out _);
        }

        return status;
    }

    /// <summary>Where a sign-in that just finished goes: the set-up page first when it's due.</summary>
    public async Task<string> AfterSignInAsync(HttpContext context, Channel.SignInResult signIn, string portalSessionId, string returnUrl)
    {
        // A silent sign-in shows nothing, and a portal's card or popup waits for exactly its own address.
        if (context.Items.ContainsKey(SilentSignInMark.SilentItem) || DockRoutes.SafeSurfaceReturn(returnUrl) is not null)
        {
            return returnUrl;
        }

        var status = await StatusAsync(new SessionRequest(signIn.Ticket, portalSessionId), context.RequestAborted);
        return status.Due ? PageFor(returnUrl) : returnUrl;
    }
}

internal static class RecoverySetupEndpoints
{
    public static void MapShipRecoverySetup(this WebApplication app)
    {
        app.MapPost(RecoverySetupGate.SkipPath, ([FromForm] string? returnUrl, HttpContext context, RecoverySetupGate gate) =>
            AnswerAsync(RecoveryOperations.SetupSkip, returnUrl, context, gate)).RequireAuthorization();
        app.MapPost(RecoverySetupGate.ConfirmPath, ([FromForm] string? returnUrl, HttpContext context, RecoverySetupGate gate) =>
            AnswerAsync(RecoveryOperations.SetupConfirm, returnUrl, context, gate)).RequireAuthorization();
    }

    /// <summary>Sends a held session's page loads (an app's sign-in request included) to the set-up page.</summary>
    public static void UseShipRecoverySetup(this WebApplication app) => app.Use(async (context, next) =>
    {
        var request = context.Request;
        if (HttpMethods.IsGet(request.Method) && request.Headers.Accept.ToString().Contains("text/html", StringComparison.OrdinalIgnoreCase) &&
            context.User.Identity?.IsAuthenticated == true && !RecoverySetupGate.IsOpen(request.Path.Value ?? "/"))
        {
            var gate = context.RequestServices.GetRequiredService<RecoverySetupGate>();
            var sessionId = context.User.FindFirst(ShipClaims.PortalSession)?.Value;
            if (gate.IsHeld(sessionId) && (await gate.StatusAsync(ShipClaims.ToSessionRequest(context.User), context.RequestAborted)) is { Due: true })
            {
                context.Response.Redirect(RecoverySetupGate.PageFor(request.PathBase + request.Path + request.QueryString));
                return;
            }
        }

        await next(context);
    });

    private static async Task<IResult> AnswerAsync(string operation, string? returnUrl, HttpContext context, RecoverySetupGate gate)
    {
        var target = ShipAuthentication.SafeReturnUrl(returnUrl);
        var status = await gate.CallAsync(operation, ShipClaims.ToSessionRequest(context.User), context.RequestAborted);
        return Results.LocalRedirect(status.Due ? RecoverySetupGate.PageFor(target) : target);
    }
}
