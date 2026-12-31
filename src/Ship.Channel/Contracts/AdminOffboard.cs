namespace Ship.Channel;

/// <summary>
/// Offboarding someone and locking down a compromised account, from the user's page in the admin console. Every step is one
/// of the console's own changes, run as the admin with its own checks and events. Nothing is deleted.
/// </summary>
public static class AdminOffboardOperations
{
    /// <summary><see cref="AdminUserRequest"/> → <see cref="AdminOffboardPreview"/>: what would change. Changes nothing.</summary>
    public const string Preview = "admin.users.offboard.preview";

    /// <summary><see cref="AdminOffboardRequest"/> → <see cref="AdminOffboardResult"/>. Always needs a recent sign-in.</summary>
    public const string Apply = "admin.users.offboard";

    /// <summary>
    /// <see cref="AdminOffboardRestoreRequest"/> → <see cref="AdminOffboardResult"/>: adds the user back to the groups SHIP
    /// recorded when it removed them, except protected, admin and help desk groups. Always needs a recent sign-in.
    /// </summary>
    public const string Restore = "admin.users.offboard.restore";
}

/// <summary>The names of <see cref="AdminOffboardStep.Step"/>.</summary>
public static class AdminOffboardSteps
{
    public const string Disable = "disable";
    public const string Password = "password";
    public const string Authenticator = "authenticator";
    public const string Passkeys = "passkeys";
    public const string Questions = "questions";
    public const string Push = "push";
    public const string Record = "record";
    public const string Groups = "groups";
    public const string Move = "move";
}

/// <param name="RemoveGroups">Take the user out of their groups, after recording them.</param>
/// <param name="MoveTo">The objectGUID of the OU to move the account to, or null to leave it where it is.</param>
/// <param name="Groups">The groups the admin was shown; only these are removed.</param>
public sealed record AdminOffboardRequest(
    SessionRequest Session, string Target, bool RemoveGroups, string? MoveTo = null, IReadOnlyList<Guid>? Groups = null);

/// <param name="Groups">The recorded groups the admin was shown; only these are added back.</param>
public sealed record AdminOffboardRestoreRequest(SessionRequest Session, string Target, IReadOnlyList<Guid>? Groups);

public sealed record AdminOffboardGroup(Guid Id, string Name);

/// <param name="Blocker">Why none of it can be done to this account, or null.</param>
/// <param name="Groups">The groups that would be removed (the primary group stays).</param>
/// <param name="GroupsProblem">Why groups can't be removed (and moving isn't offered when the directory can't do it), or null.</param>
/// <param name="Recorded">Groups recorded on the account by an earlier offboarding, which can be added back.</param>
/// <param name="CanMove">Whether this directory connection can move the account.</param>
public sealed record AdminOffboardPreview(
    AdminUserDetails User,
    string? Blocker,
    IReadOnlyList<AdminOffboardGroup> Groups,
    string? GroupsProblem,
    IReadOnlyList<AdminOffboardGroup> Recorded,
    bool CanMove,
    bool RemovesAuthenticator,
    bool RemovesQuestions,
    bool RemovesPush,
    bool RemovesPasskeys = false);

public sealed record AdminOffboardStep(string Step, bool Done, string Message);

/// <param name="Sid">The account, so the portal can end its SHIP sessions.</param>
/// <param name="Disabled">The account is disabled now; when false nothing else was changed.</param>
public sealed record AdminOffboardResult(string Sid, string SamAccountName, bool Disabled, IReadOnlyList<AdminOffboardStep> Steps);
