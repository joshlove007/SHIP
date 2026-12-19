using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Ship.Broker.Core.AppTiles;

/// <summary>
/// After a password change: the apps marked "uses your SHIP password" that the account may see, so the page can say where
/// to sign in again. Only an extra on the change, so it never fails it or holds it up: the <c>AppTiles</c> section is read
/// leniently, and anything that goes wrong or takes longer than <see cref="Budget"/> gives an empty list (event 8202).
/// </summary>
public sealed partial class PasswordApps(
    AppTileVisibility visibility, IOptionsMonitor<AppTilesPolicy> policy, TimeProvider timeProvider, ILogger<PasswordApps> logger)
{
    public static readonly TimeSpan Budget = TimeSpan.FromSeconds(3);

    public async Task<IReadOnlyList<string>> ForAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        if (policy.CurrentOrNull() is not { } current || current.Tiles.Where(tile => tile?.UsesPassword == true).ToList() is not { Count: > 0 } flagged)
        {
            return [];
        }

        // The checks stop once the answer has gone out; the bounded wait also covers a directory that ignores cancellation.
        using var budget = new CancellationTokenSource(Budget, timeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, budget.Token);
        try
        {
            var visible = await visibility.VisibleAsync(account, current, flagged, linked.Token).WaitAsync(Budget, timeProvider, cancellationToken);
            return [.. visible.Select(tile => tile.Name).Distinct(StringComparer.OrdinalIgnoreCase)];
        }
        catch (Exception ex)
        {
            // Even when the request is being cancelled: the password has already changed, and that must not look like a failure.
            LogUnknown(logger, ex, account.SamAccountName);
            return [];
        }
    }

    [LoggerMessage(EventId = 8202, Level = LogLevel.Warning,
        Message = "The apps that use the same password couldn't be worked out for {Account} after their password change, so none were listed.")]
    private static partial void LogUnknown(ILogger logger, Exception exception, string account);
}
