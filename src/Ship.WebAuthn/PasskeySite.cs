using System.Net;

namespace Ship.WebAuthn;

/// <summary>
/// The site passkeys are made for. It comes from the server's own settings, never from a request: a browser only uses a
/// passkey on the site it was made for, and that check is only as good as the value compared against.
/// </summary>
/// <param name="Id">The relying party ID: the host name.</param>
/// <param name="Origin">What the browser reports as the page's origin, such as <c>https://id.example.com</c>.</param>
public sealed record PasskeySite(string Id, string Origin)
{
    /// <summary>
    /// A site from the address people open, or null when passkeys can't work there: it has to be <c>https</c> (or
    /// <c>localhost</c>) on a host name, not an IP address, with nothing after the host.
    /// </summary>
    public static PasskeySite? TryParse(string? address)
    {
        if (!Uri.TryCreate(address?.Trim(), UriKind.Absolute, out var uri) || uri.UserInfo.Length > 0 ||
            uri.AbsolutePath != "/" || uri.Query.Length > 0 || uri.Fragment.Length > 0 || uri.HostNameType != UriHostNameType.Dns)
        {
            return null;
        }

        var host = uri.IdnHost.ToLowerInvariant();
        var local = host == "localhost";
        if (host.EndsWith('.') || IPAddress.TryParse(host, out _) || !(uri.Scheme == Uri.UriSchemeHttps || (local && uri.Scheme == Uri.UriSchemeHttp)))
        {
            return null;
        }

        var port = uri.IsDefaultPort ? string.Empty : ":" + uri.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
        return new PasskeySite(host, $"{uri.Scheme}://{host}{port}");
    }
}
