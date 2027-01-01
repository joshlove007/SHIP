using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;

namespace Ship.Portal.Auth;

/// <summary>
/// The host whose frame a Sign out button was in: the one origin the page's CSP named (so the browser only showed it there),
/// protected on the page and read back by <c>/auth/signout</c>. It decides only whether signing out there also tells the home
/// portal (back-channel logout, <see cref="Oidc.OidcBackchannelLogout"/>), so it can't be made up by another site and lasts
/// only as long as a session.
/// </summary>
internal static class SignOutFrameHost
{
    public const string Field = "frameHost";

    private const string Purpose = "Ship.Portal.SignOut.FrameHost.v1";
    private static readonly TimeSpan Lifetime = TimeSpan.FromHours(8);

    public static string Protect(IDataProtectionProvider protection, string origin) =>
        protection.CreateProtector(Purpose).ToTimeLimitedDataProtector().Protect(origin, Lifetime);

    /// <summary>The origin <see cref="Protect"/> put in the form, or null when it's missing, expired or not SHIP's.</summary>
    public static string? Read(IDataProtectionProvider protection, string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 2048)
        {
            return null;
        }

        try
        {
            return protection.CreateProtector(Purpose).ToTimeLimitedDataProtector().Unprotect(value);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }
}
