using System.Globalization;
using Ship.Channel;

namespace Ship.Broker.Core.Authenticator;

/// <summary>The <c>otpauth://</c> link authenticator apps read from a QR code (Google's Key Uri Format), and the setup the portal shows.</summary>
public static class OtpAuthUri
{
    public static AuthenticatorSetup Setup(ReadOnlySpan<byte> secret, DirectoryAccount account, string issuer, DateTimeOffset expiresAt)
    {
        ArgumentNullException.ThrowIfNull(account);
        var accountName = string.IsNullOrWhiteSpace(account.UserPrincipalName) ? account.SamAccountName : account.UserPrincipalName;
        var encoded = Base32.Encode(secret);
        return new AuthenticatorSetup(encoded, For(encoded, issuer, accountName), issuer, accountName, Totp.Digits, Totp.PeriodSeconds, expiresAt);
    }

    public static string For(string base32Secret, string issuer, string accountName) =>
        string.Create(CultureInfo.InvariantCulture,
            $"otpauth://totp/{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(accountName)}?secret={base32Secret}&issuer={Uri.EscapeDataString(issuer)}&algorithm=SHA1&digits={Totp.Digits}&period={Totp.PeriodSeconds}");
}
