using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Ship.Portal.Auth;

namespace Ship.Portal.Oidc;

/// <summary>
/// The page an app asks for with <c>prompt=consent</c> or <c>prompt=select_account</c>: who's signed in, what the app is told,
/// and a way to use another account. Its Continue link carries a data-protected note of the request and the session it was shown
/// to, so an app can't skip the page by writing the parameter itself: only the page, shown to that person, hands it out.
/// </summary>
internal sealed class OidcContinue(IDataProtectionProvider protection)
{
    public const string Parameter = "ship_continue";

    public const string PagePath = "/signin/continue";

    /// <summary>How long the page may stay open.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(15);

    private readonly ITimeLimitedDataProtector _protector =
        protection.CreateProtector("Ship.Portal.Oidc.Continue.v1").ToTimeLimitedDataProtector();

    private sealed record Note(string Request, string Session);

    /// <summary>For the Continue link: <paramref name="user"/> saw the page for the request with this fingerprint.</summary>
    public string Issue(ClaimsPrincipal user, string fingerprint) =>
        _protector.Protect(JsonSerializer.Serialize(new Note(fingerprint, SessionOf(user))), Lifetime);

    /// <summary>Whether <paramref name="token"/> is this session's Continue for this request.</summary>
    public bool Check(ClaimsPrincipal user, string? token, string fingerprint)
    {
        if (token is null || SessionOf(user) is not { Length: > 0 } session)
        {
            return false;
        }

        try
        {
            return JsonSerializer.Deserialize<Note>(_protector.Unprotect(token)) is { } note && note.Request == fingerprint && note.Session == session;
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException)
        {
            return false;
        }
    }

    private static string SessionOf(ClaimsPrincipal user) => user.FindFirstValue(ShipClaims.PortalSession) ?? string.Empty;
}
