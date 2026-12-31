namespace Ship.Broker.Core.Updates;

/// <summary>
/// What the updater needs from the operating system: the broker's folders, its service, and the portal's address. Windows
/// renames whole folders under Program Files; Linux renames the one file in /usr/local/bin.
/// </summary>
public interface IUpdateSwapHost
{
    /// <summary>What the broker runs from: a folder on Windows, the executable on Linux.</summary>
    string Current { get; }

    /// <summary>The checked release, ready to take <see cref="Current"/>'s place (same kind: folder or file).</summary>
    string Staged { get; }

    /// <summary>Where the old version goes while the new one proves itself.</summary>
    string Previous { get; }

    /// <summary>Where a new version that didn't work is kept for a look.</summary>
    string Failed { get; }

    /// <summary>The folder holding the staged release's file, manifest and signature, for the second check.</summary>
    string StagedFolder { get; }

    /// <summary>The release file's name in <see cref="StagedFolder"/>.</summary>
    string FileName { get; }

    bool Exists(string path);

    /// <summary>Why <paramref name="path"/> can't be trusted (a link, changeable by others), or null. Null for a path that doesn't exist.</summary>
    string? UntrustedReason(string path);

    /// <summary>Renames, retrying for a moment while a service that just stopped lets go of its files.</summary>
    void Rename(string source, string destination);

    void Delete(string path);

    /// <summary>Stops the broker service and waits up to <paramref name="timeout"/>.</summary>
    Task StopServiceAsync(TimeSpan timeout, CancellationToken cancellationToken);

    /// <summary>Starts the broker service (doing nothing when it already runs).</summary>
    Task StartServiceAsync(CancellationToken cancellationToken);

    /// <summary>Whether the portal answers at all, so a portal that's down isn't mistaken for a broken new broker.</summary>
    Task<bool> PortalAnswersAsync(CancellationToken cancellationToken);

    /// <summary>Waits between checks. Tests move a fake clock instead.</summary>
    Task DelayAsync(TimeSpan delay, CancellationToken cancellationToken);

    /// <summary>Removes the updater's own registration (the scheduled task); its files go at the next service start.</summary>
    void Unregister();
}
