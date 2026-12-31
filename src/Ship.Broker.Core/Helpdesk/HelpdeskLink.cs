namespace Ship.Broker.Core.Helpdesk;

/// <summary>A "set your password" link the helpdesk or an admin made, as the broker keeps it (never the token itself).</summary>
/// <param name="Id">A hash of the token.</param>
/// <param name="HelpdeskSid">Who sent it: the password is set as them when the link is used, so AD's delegation still decides.</param>
/// <param name="TargetId">The objectGUID of the account the link sets the password of.</param>
/// <param name="PasswordState">
/// The account's password as it was when the link was sent (when it was last set, and whether it must be changed): once anyone
/// changes it, the link stops working, so a link can't undo a later reset.
/// </param>
/// <param name="MayUnlock">Whether the caller check done before the link was sent also met the unlock rule, so using it may unlock the account.</param>
public sealed record HelpdeskLink(
    string Id,
    string HelpdeskSid,
    string HelpdeskName,
    Guid TargetId,
    string TargetSid,
    string SamAccountName,
    string DisplayName,
    DateTimeOffset ExpiresAt,
    int TriesLeft,
    (DateTimeOffset? LastSet, bool MustChange) PasswordState = default,
    bool MayUnlock = false,
    bool FromAdmin = false,
    bool Enrol = false);
