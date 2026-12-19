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

    /// <summary>
    /// "Must change at next sign-in" was asked for an account whose password is set never to expire, where Windows ignores
    /// it. Nothing was changed.
    /// </summary>
    MustChangeNotPossible,

    /// <summary>
    /// "Must change at next sign-in" was asked for a user who may not be allowed to change their password (their permissions
    /// deny it, or SHIP couldn't read them), so they couldn't sign in. Nothing was changed.
    /// </summary>
    MayNotChangePassword,

    /// <summary>The object changed since it was read: a value to remove was gone, or a single-valued attribute was set meanwhile.</summary>
    Conflict,

    /// <summary>Active Directory refused a value (a constraint of the attribute or the object).</summary>
    ValueRejected,
    Failed,

    /// <summary>Another object already has the name (the DN, the sAMAccountName or the UPN).</summary>
    NameTaken,

    /// <summary>SHIP doesn't make this change: the result wouldn't be what was asked (say, a deny it doesn't remove stays). Nothing was written.</summary>
    Unsupported,

    /// <summary>
    /// The admin asked to have to change their own password at next sign-in while they aren't allowed to change it (or SHIP
    /// couldn't read whether they are), which would lock them out. Nothing was changed.
    /// </summary>
    SelfLockout,

    /// <summary>
    /// The change was written, but reading it back showed something else or nothing (Active Directory rewrote an entry, or
    /// someone wrote at the same moment). Only permissions writes (<see cref="DaclWrite.Apply"/>) report it: every one whose
    /// read-back can't be read, and those that ask for it also when the read-back differs. The caller records what it wrote
    /// instead of retrying a change that's already made, and says it was saved but couldn't be checked.
    /// </summary>
    Unverified,
}
