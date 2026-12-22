using Ship.Core.Dock;

namespace Ship.Portal.Components.Layout;

/// <summary>
/// Something a Dock host can flag on SHIP's tab (<c>dock:badge</c>): the password expires soon or has, or there's no way set
/// up yet to reset a forgotten one. Null when there's nothing to flag.
/// </summary>
/// <param name="Tone"><c>info</c>, <c>warning</c> or <c>danger</c>.</param>
/// <param name="Reason">A Dock badge reason token.</param>
internal sealed record FramedBadge(string Tone, string Label, string Reason)
{
    /// <summary>How many days before it expires a password counts as expiring soon (as on My profile).</summary>
    public const int NoticeDays = 14;

    /// <param name="promptRecovery">The broker asks this person to set up a way to reset a forgotten password (they have none yet).</param>
    public static FramedBadge? For(Channel.UserProfile? profile, bool promptRecovery, DateTimeOffset now)
    {
        if (profile is { PasswordMustChange: true })
        {
            return new(DockProtocol.Tones.Danger, "Your password must be changed", DockProtocol.BadgeReasons.PasswordExpiry);
        }

        if (profile is { PasswordNeverExpires: false, PasswordExpires: { } expires })
        {
            var days = (expires - now).TotalDays;
            if (days <= 0)
            {
                return new(DockProtocol.Tones.Danger, "Your password has expired", DockProtocol.BadgeReasons.PasswordExpiry);
            }

            if (days < NoticeDays)
            {
                var whole = (int)Math.Ceiling(days);
                return new(DockProtocol.Tones.Warning, whole == 1 ? "Your password expires in 1 day" : $"Your password expires in {whole} days",
                    DockProtocol.BadgeReasons.PasswordExpiry);
            }
        }

        return promptRecovery ? new(DockProtocol.Tones.Info, "Set up a way to reset your password", DockProtocol.BadgeReasons.RecoveryMissing) : null;
    }
}
