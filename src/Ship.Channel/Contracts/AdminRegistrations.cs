namespace Ship.Channel;

/// <summary>
/// Accounts people created themselves that wait for an administrator (<c>Registration:RequireApproval</c>): the console's
/// list, and approving or declining one. Both run as the admin.
/// </summary>
public static class AdminRegistrationOperations
{
    /// <summary><see cref="AdminPendingRegistrationsRequest"/> → <see cref="AdminPendingRegistrationList"/>.</summary>
    public const string List = "admin.registrations.list";

    /// <summary><see cref="AdminRegistrationDecisionRequest"/> → <see cref="AdminUserDetails"/>.</summary>
    public const string Decide = "admin.registrations.decide";
}

public sealed record AdminPendingRegistrationsRequest(SessionRequest Session);

/// <param name="Container">The OU the account was created in.</param>
public sealed record AdminPendingRegistration(
    Guid Id, string DisplayName, string SamAccountName, string UserPrincipalName, string? RecoveryEmail, DateTimeOffset? Created, string Container);

/// <param name="More">There were more than SHIP lists at once; decide some to see the rest.</param>
/// <param name="ApprovalRequired">Whether new accounts wait for approval at the moment.</param>
public sealed record AdminPendingRegistrationList(IReadOnlyList<AdminPendingRegistration> Accounts, bool More, bool ApprovalRequired);

/// <param name="Approve">True turns the account on; false leaves it off and marks it declined.</param>
public sealed record AdminRegistrationDecisionRequest(SessionRequest Session, Guid Account, bool Approve);
