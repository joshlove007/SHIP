namespace Ship.Channel;

/// <summary>
/// Updating the broker from the portal. The portal can only ask for a version: the broker decides where it comes from (the
/// fixed GitHub release of SHIP), whether it's genuine (a manifest signed by a key compiled into the broker), and refuses
/// anything that isn't newer. See docs/broker.md, "Updating".
/// </summary>
public static class BrokerUpdateOperations
{
    /// <summary>
    /// <see cref="BrokerUpdateRequest"/> → <see cref="BrokerUpdateStatus"/>: starts downloading, checking and installing that
    /// version. Needs an admin who proved who they are just now, whatever "Confirm it's you" is set to. The answer comes as
    /// soon as the download starts; follow it with <see cref="Status"/>.
    /// </summary>
    public const string Update = "broker.update";

    /// <summary><see cref="SessionRequest"/> (an admin's) → <see cref="BrokerUpdateStatus"/>: what the latest update is doing or did.</summary>
    public const string Status = "broker.update-status";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values of <see cref="BrokerUpdateOperations.Update"/>. Nothing was changed for any of them.</summary>
public static class BrokerUpdateErrorCodes
{
    /// <summary>"Update from the portal" is off in the broker's BrokerUpdates settings.</summary>
    public const string Off = "broker_update_off";

    /// <summary>The admin didn't prove who they are recently enough (<c>ProtectedActionMaxSignInAge</c>).</summary>
    public const string ConfirmNeeded = "broker_update_confirm";

    /// <summary>Not a release version (digits, dots and an optional prerelease tag; no <c>v</c>).</summary>
    public const string InvalidVersion = "broker_update_invalid_version";

    /// <summary>This broker can't update itself (no release key pinned, no updater installed, an untrusted folder).</summary>
    public const string Unavailable = "broker_update_unavailable";

    /// <summary>An update is already running.</summary>
    public const string InProgress = "broker_update_in_progress";

    /// <summary>More than three updates were asked for within an hour.</summary>
    public const string RateLimited = "broker_update_rate_limited";

    /// <summary>The version isn't newer than the running one.</summary>
    public const string NotNewer = "broker_update_not_newer";
}

/// <summary>Payload of <see cref="BrokerUpdateOperations.Update"/>: the version to install, for example <c>1.6.0</c>.</summary>
public sealed record BrokerUpdateRequest(SessionRequest Session, string Version);

/// <summary>Where an update is. The portal shows each one in turn.</summary>
public enum BrokerUpdateStep
{
    /// <summary>No update has run (or the last one finished, see <see cref="BrokerUpdateStatus.Result"/>).</summary>
    None,

    Downloading,

    /// <summary>Checking the manifest's signature and the file's hash.</summary>
    Verifying,

    /// <summary>The updater (outside the broker service) is stopping it and swapping the files.</summary>
    Installing,

    /// <summary>The new broker was started; waiting for it to reconnect to the portal.</summary>
    Reconnecting,

    /// <summary>The new broker didn't come up; the old one is being put back.</summary>
    RollingBack,

    Finished,
}

public enum BrokerUpdateResult
{
    None,

    /// <summary>The new version is running and connected.</summary>
    Updated,

    /// <summary>The new version didn't work, so the old one runs again.</summary>
    RolledBack,

    /// <summary>Refused or failed before anything was installed: the old version never stopped.</summary>
    NotChanged,

    /// <summary>The update and putting back the old version both failed. The reason says what is on disk.</summary>
    Failed,
}

/// <summary>Answer of both update operations.</summary>
/// <param name="CanSelfUpdate">Whether this broker can update itself at all; when not, <see cref="Unavailable"/> says why.</param>
/// <param name="RunningVersion">The broker that answered.</param>
/// <param name="Available">A newer signed release the daily check found, if it's on and found one.</param>
public sealed record BrokerUpdateStatus(
    bool CanSelfUpdate,
    string? Unavailable,
    string RunningVersion,
    BrokerUpdateStep Step,
    BrokerUpdateResult Result,
    string? From = null,
    string? To = null,
    string? Reason = null,
    string? RequestedBy = null,
    DateTimeOffset? StartedAt = null,
    DateTimeOffset? FinishedAt = null,
    string? Available = null);
