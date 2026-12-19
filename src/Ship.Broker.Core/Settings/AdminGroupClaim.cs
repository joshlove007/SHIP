namespace Ship.Broker.Core.Settings;

/// <summary>How <see cref="SettingsService.ClaimAdminGroupAsync"/> went: written, or refused with a code, words for the admin and a reason for the log.</summary>
public sealed record AdminGroupClaim(string? ErrorCode, string? Message, string? Reason)
{
    public static AdminGroupClaim Claimed { get; } = new(null, null, null);

    public bool IsClaimed => ErrorCode is null;

    public static AdminGroupClaim Refused(string errorCode, string message, string reason) => new(errorCode, message, reason);
}
