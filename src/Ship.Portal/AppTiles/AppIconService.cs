using System.Security.Claims;
using System.Text.Json;
using Ship.Broker.Core.AppTiles;
using Ship.Channel;
using Ship.Portal.Broker;

namespace Ship.Portal.AppTiles;

/// <summary>
/// Settings' "Use the site's icon": checks the admin with the broker (a current admin who signed in recently), reads the
/// saved <c>AppTiles:AllowPrivateNetwork</c> (never what's on screen and not saved yet), fetches the icon once and stores it.
/// </summary>
internal sealed partial class AppIconService(
    AdminClient admin, SettingsClient settings, FaviconFetcher fetcher, AppIconStore store, ILogger<AppIconService> logger)
{
    /// <summary>The stored icon's name, or what to tell the admin.</summary>
    public async Task<(string? Id, string? Problem)> FetchSiteIconAsync(ClaimsPrincipal user, string? url, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);
        var account = user.Identity?.Name ?? "someone";
        var host = HostOf(url);
        var (allowed, errorCode) = await admin.AuthorizeChangeAsync(user, cancellationToken);
        if (!allowed)
        {
            var refusal = AppIconEndpoints.Refusal(errorCode);
            LogFetchFailed(logger, account, host, "not allowed: " + (errorCode ?? "unknown"));
            return (null, refusal);
        }

        var allowPrivateNetwork = await AllowPrivateNetworkAsync(user, cancellationToken);
        string? id;
        string? problem;
        try
        {
            var result = await fetcher.FetchAsync(url ?? string.Empty, allowPrivateNetwork, cancellationToken);
            (id, problem) = result.Icon is { } fetched ? store.Save(fetched) : (null, result.Problem ?? "no icon");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Whatever a site sends must never take the Settings page down with it.
            LogFetchFailed(logger, account, host, ex.GetType().Name);
            return (null, "The site's icon couldn't be used. Upload one or pick a built-in icon.");
        }

        if (id is null)
        {
            LogFetchFailed(logger, account, host, problem ?? "not stored");
            return (null, problem);
        }

        LogFetched(logger, id, host, account);
        return (id, null);
    }

    // The saved setting only; anything that can't be read counts as "not allowed".
    private async Task<bool> AllowPrivateNetworkAsync(ClaimsPrincipal user, CancellationToken cancellationToken)
    {
        var overview = (await settings.GetAsync(user, AppTilesPolicy.SectionName, cancellationToken)).Value;
        var field = overview?.Details.FirstOrDefault(section => section.Key == AppTilesPolicy.SectionName)?.Fields
            .FirstOrDefault(candidate => candidate.Key == nameof(AppTilesPolicy.AllowPrivateNetwork));
        return field?.Value is { ValueKind: JsonValueKind.True };
    }

    private static string HostOf(string? url) => Ship.Core.AppTiles.AppTileUrl.Parse(url)?.IdnHost ?? "an address that isn't one";

    [LoggerMessage(EventId = 8212, Level = LogLevel.Information, Message = "App icon {Icon} fetched from {Host} for an app tile by {Account}.")]
    private static partial void LogFetched(ILogger logger, string icon, string host, string account);

    [LoggerMessage(EventId = 8213, Level = LogLevel.Warning, Message = "Fetching an app tile's icon from {Host} for {Account} failed: {Reason}.")]
    private static partial void LogFetchFailed(ILogger logger, string account, string host, string reason);
}
