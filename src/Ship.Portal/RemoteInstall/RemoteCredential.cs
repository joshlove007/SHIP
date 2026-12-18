using System.Net;
using System.Text.RegularExpressions;

namespace Ship.Portal.RemoteInstall;

/// <summary>
/// The domain admin account an admin typed on the setup page, held only while one remote install runs. The password is
/// kept in an array that <see cref="Dispose"/> clears; it is never logged, stored or shown.
/// </summary>
/// <remarks>
/// The browser sends the password as a string, and the NTLM code in .NET reads it as one, so copies exist that can't be
/// wiped. They are dropped as soon as the install ends and the garbage collector reclaims them.
/// </remarks>
internal sealed partial class RemoteCredential : IDisposable
{
    public const int MaxPasswordLength = 256;
    private const string AccountFormat = "Enter the username as DOMAIN\\username or username@domain.";

    private readonly Lock _gate = new();
    private char[]? _password;

    private RemoteCredential(string userName, string? domain, char[] password)
    {
        UserName = userName;
        Domain = domain;
        _password = password;
    }

    /// <summary>The account name without the domain, or a whole user principal name (<c>admin@example.local</c>).</summary>
    public string UserName { get; }

    /// <summary>The NetBIOS or DNS domain from <c>DOMAIN\user</c>, or null for a user principal name.</summary>
    public string? Domain { get; }

    /// <summary>How the account is shown and logged: <c>DOMAIN\user</c> or <c>user@domain</c>. Never the password.</summary>
    public string DisplayName => Domain is null ? UserName : $"{Domain}\\{UserName}";

    public bool IsCleared
    {
        get
        {
            lock (_gate)
            {
                return _password is null;
            }
        }
    }

    /// <summary>
    /// Accepts <c>DOMAIN\user</c> or <c>user@domain.example</c>, and a password; anything else is refused with a message
    /// for the person who typed it.
    /// </summary>
    public static bool TryCreate(string? account, string? password, out RemoteCredential? credential, out string? problem)
    {
        credential = null;
        var text = account?.Trim() ?? string.Empty;
        string? domain = null;
        var userName = text;
        var slash = text.IndexOf('\\', StringComparison.Ordinal);
        if (slash >= 0)
        {
            domain = text[..slash];
            userName = text[(slash + 1)..];
            if (!DomainPattern().IsMatch(domain) || !SamAccountNamePattern().IsMatch(userName))
            {
                problem = AccountFormat;
                return false;
            }
        }
        else if (!UserPrincipalNamePattern().IsMatch(text))
        {
            problem = AccountFormat;
            return false;
        }

        if (string.IsNullOrEmpty(password))
        {
            problem = "Enter the password.";
            return false;
        }

        if (password.Length > MaxPasswordLength || password.Any(char.IsControl))
        {
            problem = "That password can't be right: it's too long or has characters a password can't have.";
            return false;
        }

        problem = null;
        credential = new RemoteCredential(userName, domain, password.ToCharArray());
        return true;
    }

    /// <summary>A credential for one sign-in to the DC. Throws once the install has ended and the password was cleared.</summary>
    public NetworkCredential ToNetworkCredential()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_password is null, this);
            return new NetworkCredential(UserName, new string(_password), Domain ?? string.Empty);
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_password is not null)
            {
                Array.Clear(_password);
                _password = null;
            }
        }
    }

    public override string ToString() => DisplayName;

    // A NetBIOS name (EXAMPLE) or a DNS name (example.local).
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9.-]{0,253}$", RegexOptions.CultureInvariant)]
    private static partial Regex DomainPattern();

    // What sAMAccountName allows: up to 20 characters, none of " / \ [ ] : ; | = , + * ? < > @.
    [GeneratedRegex(@"^[^""/\\\[\]:;|=,+*?<>@\s][^""/\\\[\]:;|=,+*?<>@]{0,19}$", RegexOptions.CultureInvariant)]
    private static partial Regex SamAccountNamePattern();

    [GeneratedRegex(@"^[^""/\\\[\]:;|=,+*?<>@\s]{1,64}@[A-Za-z0-9][A-Za-z0-9.-]{0,253}$", RegexOptions.CultureInvariant)]
    private static partial Regex UserPrincipalNamePattern();
}
