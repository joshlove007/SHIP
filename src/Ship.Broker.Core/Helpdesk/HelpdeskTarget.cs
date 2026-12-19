using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Recovery;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>A user the helpdesk opened, as the helpdesk user can read them, with their recovery details as the broker reads them.</summary>
/// <param name="Recovery">The recovery email, adminCount and groups, read with the broker's rights; null when they couldn't be read.</param>
/// <param name="Refusal">Why the helpdesk can't act on this account, for the helpdesk user; null when it can.</param>
/// <param name="RefusalReason">The same, for the event log.</param>
public sealed record HelpdeskTarget(AdminUserDetails User, RecoveryAccount? Recovery, string? Refusal, string? RefusalReason)
{
    public DirectoryAccount Account => AdminActions.ToAccount(User);

    public string Sid => User.Summary.Sid;

    /// <summary>How the event log names the account: "ann.example (guid)".</summary>
    public string Label => $"{User.Summary.SamAccountName} ({User.Summary.Id:D})";

    /// <summary>The recovery email on file, trimmed; null when there's none.</summary>
    public string? RecoveryEmail => Recovery?.RecoveryEmail?.Trim() is { Length: > 0 } address ? address : null;
}
