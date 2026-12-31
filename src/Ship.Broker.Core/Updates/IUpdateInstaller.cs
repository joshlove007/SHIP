namespace Ship.Broker.Core.Updates;

/// <summary>
/// The host's half of an update, on the broker service's side: where a release is staged and how the updater, which runs
/// outside the service, is started. Windows registers a one-off scheduled task; Linux asks a root systemd unit.
/// </summary>
public interface IUpdateInstaller
{
    /// <summary>The release file this broker runs (<c>ship-broker.exe</c>, <c>ship-broker-linux-x64</c>, ...).</summary>
    string FileName { get; }

    /// <summary>The version running now (its informational version, such as <c>1.5.3+abc123</c>).</summary>
    string RunningVersion { get; }

    /// <summary>Why this broker can't update itself, in words for an admin; null when it can.</summary>
    string? Unavailable();

    /// <summary>
    /// An empty, trusted folder for the release. Anything left over from an earlier attempt is removed first.
    /// </summary>
    /// <exception cref="UpdateRefusedException">A folder the update uses exists and can't be trusted.</exception>
    string PrepareStaging();

    /// <summary>Removes the staging folder after a refused or failed download.</summary>
    void DiscardStaging();

    /// <summary>Starts the updater for <paramref name="staged"/>. The service is stopped by it shortly after.</summary>
    Task HandOffAsync(StagedRelease staged, CancellationToken cancellationToken);

    /// <summary>At service start: removes what a finished update left behind (the updater's copy, its task).</summary>
    void CleanUp();
}

/// <summary>The update can't go ahead; the message says why, for an admin.</summary>
public sealed class UpdateRefusedException : Exception
{
    public UpdateRefusedException()
    {
    }

    public UpdateRefusedException(string message)
        : base(message)
    {
    }

    public UpdateRefusedException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
