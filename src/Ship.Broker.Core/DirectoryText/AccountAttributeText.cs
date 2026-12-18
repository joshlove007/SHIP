using System.Globalization;

namespace Ship.Broker.Core.DirectoryText;

/// <summary>
/// Reading the account attributes SHIP decides on, the same way in both directory classes, so that a value that's missing
/// (unreadable to whoever asked) or can't be parsed never reads as the harmless one: unknown state refuses, a protection
/// marker that can't be read counts as set.
/// </summary>
public static class AccountAttributeText
{
    /// <summary>userAccountControl, or null when it's missing or isn't a number (then the account counts as disabled).</summary>
    public static int? UserAccountControl(string? value) =>
        int.TryParse(value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var flags) ? flags : null;

    /// <summary>msDS-User-Account-Control-Computed, or null when it's missing or isn't a number.</summary>
    public static int? ComputedFlags(string? value) => UserAccountControl(value);

    /// <summary>
    /// adminCount as protection: missing or 0 is not protected; 1, or anything else (including a value that can't be
    /// parsed), is.
    /// </summary>
    public static bool IsProtected(string? adminCount) =>
        !string.IsNullOrWhiteSpace(adminCount) && adminCount.Trim() != "0";

    /// <summary>adminCount as a number for callers that keep it: see <see cref="IsProtected"/>.</summary>
    public static int AdminCount(string? adminCount) => IsProtected(adminCount) ? 1 : 0;

    /// <summary>isCriticalSystemObject: missing or FALSE is not critical; TRUE, or a value that can't be read, is.</summary>
    public static bool IsCriticalSystemObject(string? value) =>
        !string.IsNullOrWhiteSpace(value) && !string.Equals(value.Trim(), "FALSE", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// accountExpires: true with the expiry (null for never: 0 or Int64.MaxValue), false when it's missing or can't be
    /// read, which is unknown. Every Active Directory user has it.
    /// </summary>
    public static bool TryAccountExpires(string? value, out DateTimeOffset? expires)
    {
        expires = null;
        if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var fileTime))
        {
            return false;
        }

        if (fileTime is 0 or long.MaxValue)
        {
            return true;
        }

        try
        {
            expires = new DateTimeOffset(DateTime.FromFileTimeUtc(fileTime));
            return true;
        }
        catch (ArgumentOutOfRangeException)
        {
            // Past the largest date .NET has: as good as never.
            return true;
        }
    }

    /// <summary>pwdLastSet as AD writes it (a file time, 0 for "must change"); false when it's missing or can't be read.</summary>
    public static bool IsReadablePwdLastSet(string? value) => long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out _);

    /// <summary>
    /// Locked out, as far as lockoutTime says (when msDS-User-Account-Control-Computed can't be read): missing or 0 is not
    /// locked, a time is, and a value that can't be read counts as locked.
    /// </summary>
    public static bool LockoutTimeSaysLocked(string? lockoutTime) =>
        !string.IsNullOrWhiteSpace(lockoutTime) && (!long.TryParse(lockoutTime, NumberStyles.None, CultureInfo.InvariantCulture, out var time) || time != 0);
}