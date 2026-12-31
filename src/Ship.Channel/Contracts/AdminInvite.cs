namespace Ship.Channel;

/// <summary>Inviting someone from the admin console: a one-time link to choose a password and set up the second factor.</summary>
public static class AdminInviteOperations
{
    /// <summary><see cref="AdminUserRequest"/> → <see cref="AdminInviteResult"/>. Always needs a recent sign-in.</summary>
    public const string Create = "admin.users.invite";

    /// <summary><see cref="AdminUserRequest"/> → <see cref="AdminInviteCancelResult"/>: ends the user's waiting set-password link.</summary>
    public const string Cancel = "admin.users.invite.cancel";
}

/// <param name="Ended">False when no link was waiting.</param>
public sealed record AdminInviteCancelResult(bool Ended);

/// <param name="Link">The whole address, or only "/set-password#..." when the broker has no portal address.</param>
public sealed record AdminInviteResult(string Link, DateTimeOffset ExpiresAt)
{
    public override string ToString() => $"{nameof(AdminInviteResult)} {{ ExpiresAt = {ExpiresAt:u} }}";
}
