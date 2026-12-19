using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Ship.Broker.Core.PushChannels;

/// <summary>A user's destination as read: none, one, or one that couldn't be read (which never counts).</summary>
public sealed record PushDestinationRead(PushDestination? Destination, bool Unreadable)
{
    public static readonly PushDestinationRead None = new(null, false);

    public static readonly PushDestinationRead Failed = new(null, true);
}

/// <summary>
/// Reads and saves users' confirmed push destinations in the store the policy names, sealed to the account. Failing closed:
/// a store, key or value that can't be used reads as <see cref="PushDestinationRead.Failed"/>, which every caller treats
/// as no destination (recovery and notices skip it, My profile says to set it up again).
/// </summary>
public sealed partial class PushDestinations(
    IEnumerable<IPushDestinationStore> stores, PushDestinationSeal seal, IOptionsMonitor<PushChannelsPolicy> policy, ILogger<PushDestinations> logger)
{
    private readonly IReadOnlyList<IPushDestinationStore> _stores = [.. stores];

    public async Task<PushDestinationRead> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        try
        {
            var value = await Store().ReadAsync(account, cancellationToken);
            if (value is null)
            {
                return PushDestinationRead.None;
            }

            if (seal.Open(account.Sid, value) is { } destination)
            {
                return new PushDestinationRead(destination, false);
            }

            LogUnreadable(logger, account.SamAccountName, "the stored value isn't one SHIP sealed for this account");
            return PushDestinationRead.Failed;
        }
#pragma warning disable CA1031 // Any store failure counts as a destination that can't be used.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogUnreadable(logger, account.SamAccountName, ex.GetType().Name);
            return PushDestinationRead.Failed;
        }
    }

    /// <summary>
    /// The destination SHIP may send to for <paramref name="account"/> under <paramref name="current"/>: confirmed, readable,
    /// on a channel that's still on, and confirmed on the server the channel points to now. Null otherwise.
    /// </summary>
    public async Task<PushDestination?> UsableAsync(DirectoryAccount account, PushChannelsPolicy current, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(current);
        if (!current.Enabled.Any())
        {
            return null;
        }

        return Usable(await ReadAsync(account, cancellationToken), current);
    }

    /// <summary>The destination of <paramref name="read"/> when SHIP may send to it under <paramref name="current"/> (<see cref="UsableAsync"/>), or null.</summary>
    public static PushDestination? Usable(PushDestinationRead read, PushChannelsPolicy current)
    {
        ArgumentNullException.ThrowIfNull(read);
        ArgumentNullException.ThrowIfNull(current);
        return read.Destination is { } destination && current.IsOn(destination.Kind) && IsCurrent(destination, current) ? destination : null;
    }

    /// <summary>Whether <paramref name="destination"/> was confirmed on the server its channel points to under <paramref name="current"/>.</summary>
    public static bool IsCurrent(PushDestination destination, PushChannelsPolicy current)
    {
        ArgumentNullException.ThrowIfNull(destination);
        return string.Equals(destination.Endpoint, PushSecrets.Endpoint(destination.Kind, current), StringComparison.Ordinal);
    }

    /// <summary>Saves <paramref name="destination"/> (or removes the user's when null). False when the store refused or failed.</summary>
    public async Task<bool> SaveAsync(DirectoryAccount account, PushDestination? destination, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        try
        {
            return await Store().WriteAsync(account, destination is null ? null : seal.Seal(account.Sid, destination), cancellationToken);
        }
#pragma warning disable CA1031 // The caller reports it as not saved.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogSaveFailed(logger, ex, account.SamAccountName);
            return false;
        }
    }

    private IPushDestinationStore Store()
    {
        var storage = policy.CurrentValue.Storage;
        return _stores.LastOrDefault(store => store.Storage == storage)
            ?? throw new InvalidOperationException($"{PushChannelsPolicy.SectionName}:Storage {storage} isn't available here.");
    }

    [LoggerMessage(EventId = 6406, Level = LogLevel.Error, Message = "The push destination of {Account} can't be used, so it counts as none: {Reason}.")]
    private static partial void LogUnreadable(ILogger logger, string account, string reason);

    [LoggerMessage(EventId = 6407, Level = LogLevel.Error, Message = "Saving the push destination of {Account} failed.")]
    private static partial void LogSaveFailed(ILogger logger, Exception exception, string account);
}
