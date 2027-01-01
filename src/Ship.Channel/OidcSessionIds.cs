using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Ship.Channel;

/// <summary>
/// The <c>sid</c> SHIP gives apps for a session (in ID tokens, and in back-channel logout tokens when it ends). The broker works
/// it out from the portal session id it is shown with every request, the portal from its own record of the session (which
/// keeps only a hash of that id), so both get the same value without either storing it. It can't be turned back into the
/// session id or the record's id, and it's the same for every app the session signs in to.
/// </summary>
public static class OidcSessionIds
{
    /// <summary>How long a <c>sid</c> is: 22 characters of base64url (128 bits).</summary>
    public const int Length = 22;

    /// <summary>The <c>sid</c> for a portal session id (broker side).</summary>
    public static string ForPortalSession(string portalSessionId)
    {
        ArgumentException.ThrowIfNullOrEmpty(portalSessionId);
        return ForSessionRecord(Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(portalSessionId))));
    }

    /// <summary>The <c>sid</c> for the portal's record of a session, whose id is the base64url SHA-256 of the session id.</summary>
    public static string ForSessionRecord(string recordId)
    {
        ArgumentException.ThrowIfNullOrEmpty(recordId);
        return Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes("ship.oidc.sid:" + recordId)).AsSpan(0, 16));
    }

    /// <summary>Whether <paramref name="sid"/> looks like one SHIP made.</summary>
    public static bool IsValid(string? sid) =>
        sid is { Length: Length } && sid.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
}
