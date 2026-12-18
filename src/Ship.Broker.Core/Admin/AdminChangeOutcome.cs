namespace Ship.Broker.Core.Admin;

/// <summary>What happened when the directory was asked to change a user.</summary>
public enum AdminChangeOutcome
{
    Done,
    NotFound,
    /// <summary>Active Directory refused: the admin lacks the permission.</summary>
    AccessDenied,
    /// <summary>The new password breaks the domain's length or complexity rules.</summary>
    PasswordRejected,
    /// <summary>The password was reset but the follow-up (must change, unlock) failed.</summary>
    PartiallyApplied,
    Failed,
}
