using System.Text.Json;
using System.Text.Json.Serialization;
using Ship.Channel;

namespace Ship.Broker.Core.Updates;

/// <summary>Where an update is, kept on disk so the updater can carry on (or roll back) after a crash or a reboot.</summary>
public enum UpdateStep
{
    /// <summary>The broker service is downloading. If the service restarts now, the update is dropped.</summary>
    Downloading,

    /// <summary>The broker service is checking the download.</summary>
    Verifying,

    /// <summary>Downloaded and checked; the updater has been asked to install it.</summary>
    Staged,

    /// <summary>The updater stopped the service and is renaming folders.</summary>
    Swapping,

    /// <summary>The new files are in place and the service was started; waiting for it to connect.</summary>
    Swapped,

    /// <summary>The new broker didn't connect; putting the old one back.</summary>
    RollingBack,

    Finished,
}

/// <summary><c>update.json</c>: the latest update, as both the broker service and the updater see it.</summary>
public sealed record UpdateState
{
    public required string From { get; init; }

    public required string To { get; init; }

    public UpdateStep Step { get; init; }

    public DateTimeOffset StartedAt { get; init; }

    /// <summary>The admin's account name, for the record.</summary>
    public string? RequestedBy { get; init; }

    public BrokerUpdateResult Result { get; init; }

    public string? Reason { get; init; }

    /// <summary>Whether the old broker was connected to the portal when the update began (only then is a silent new one a failure).</summary>
    public bool WasConnected { get; init; }

    /// <summary>When the new broker was started, for the five minutes it has to connect.</summary>
    public DateTimeOffset? SwappedAt { get; init; }

    public DateTimeOffset? FinishedAt { get; init; }

    /// <summary>Which pinned key signed the release, and the file's SHA-256.</summary>
    public string? KeyId { get; init; }

    public string? Sha256 { get; init; }

    public bool IsFinished => Step == UpdateStep.Finished;

    public UpdateState Finish(BrokerUpdateResult result, string? reason, DateTimeOffset at) =>
        this with { Step = UpdateStep.Finished, Result = result, Reason = reason, FinishedAt = at };

    /// <summary>The step as the portal shows it.</summary>
    public BrokerUpdateStep PortalStep => Step switch
    {
        UpdateStep.Downloading => BrokerUpdateStep.Downloading,
        UpdateStep.Verifying => BrokerUpdateStep.Verifying,
        UpdateStep.Staged or UpdateStep.Swapping => BrokerUpdateStep.Installing,
        UpdateStep.Swapped => BrokerUpdateStep.Reconnecting,
        UpdateStep.RollingBack => BrokerUpdateStep.RollingBack,
        _ => BrokerUpdateStep.Finished,
    };
}

/// <summary>Where <see cref="UpdateState"/> is kept.</summary>
public interface IUpdateStateStore
{
    UpdateState? Read();

    void Write(UpdateState state);
}

/// <summary>
/// A JSON file, replaced in one step on every write so a crash never leaves half of it. The host puts it in a folder only the
/// broker's own account (and the updater) can change.
/// </summary>
public sealed class UpdateStateFile(string path) : IUpdateStateStore
{
    private const int MaxBytes = 64 * 1024;

    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() },
        WriteIndented = true,
    };

    public string Path => path;

    public UpdateState? Read()
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length > MaxBytes || info.LinkTarget is not null)
            {
                return null;
            }

            return JsonSerializer.Deserialize<UpdateState>(File.ReadAllBytes(path), Json);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    public void Write(UpdateState state)
    {
        var temporary = path + ".tmp";
        File.WriteAllBytes(temporary, JsonSerializer.SerializeToUtf8Bytes(state, Json));
        File.Move(temporary, path, overwrite: true);
    }
}

/// <summary>
/// <c>connected.json</c>: written by the broker each time it has introduced itself to the portal (where it logs event 2001),
/// so the updater can tell that the new version came up and connected.
/// </summary>
public sealed class ConnectedFile(string path)
{
    public sealed record Connected(string Version, DateTimeOffset At);

    public void Write(string version, DateTimeOffset at)
    {
        var temporary = path + ".tmp";
        File.WriteAllBytes(temporary, JsonSerializer.SerializeToUtf8Bytes(new Connected(version, at), UpdateStateFile.Json));
        File.Move(temporary, path, overwrite: true);
    }

    public Connected? Read()
    {
        try
        {
            var info = new FileInfo(path);
            return info.Exists && info.Length <= 4096 && info.LinkTarget is null
                ? JsonSerializer.Deserialize<Connected>(File.ReadAllBytes(path), UpdateStateFile.Json)
                : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }
}
