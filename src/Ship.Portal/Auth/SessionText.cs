namespace Ship.Portal.Auth;

/// <summary>How someone signed in, as kept with their session.</summary>
internal static class SignInMethods
{
    public const string Password = "password";
    public const string Microsoft = "microsoft";
    private const string AuthenticatorSuffix = "+authenticator";

    /// <summary><paramref name="method"/>, finished with a code from the account's authenticator app.</summary>
    public static string WithAuthenticator(string method) => method.EndsWith(AuthenticatorSuffix, StringComparison.Ordinal) ? method : method + AuthenticatorSuffix;

    public static string Describe(string? method) => method switch
    {
        Password => "Password",
        Password + AuthenticatorSuffix => "Password and authenticator app",
        Microsoft => "Microsoft",
        Microsoft + AuthenticatorSuffix => "Microsoft and authenticator app",
        _ => "Unknown",
    };

    /// <summary>A method read back from a cookie, or <see cref="Password"/> for one SHIP doesn't know.</summary>
    public static string Known(string? method) => method is Password or Microsoft ? method : Password;
}

/// <summary>A short, human description of a browser from its User-Agent ("Firefox on Android"), for the sessions list.</summary>
/// <remarks>Only fixed names come out, never text from the header itself, so nothing the browser sends reaches the page or the file.</remarks>
internal static class UserAgentText
{
    private const int MaxRead = 512;

    public static string Describe(string? userAgent)
    {
        if (string.IsNullOrWhiteSpace(userAgent))
        {
            return "Unknown browser";
        }

        var text = userAgent.Length > MaxRead ? userAgent[..MaxRead] : userAgent;
        var browser = Has(text, "Edg/") || Has(text, "EdgA/") || Has(text, "EdgiOS/") ? "Edge"
            : Has(text, "OPR/") || Has(text, "Opera") ? "Opera"
            : Has(text, "SamsungBrowser/") ? "Samsung Internet"
            : Has(text, "Firefox/") || Has(text, "FxiOS/") ? "Firefox"
            : Has(text, "CriOS/") || Has(text, "Chrome/") || Has(text, "Chromium/") ? "Chrome"
            : Has(text, "Safari/") ? "Safari"
            : null;
        var system = Has(text, "iPhone") ? "iPhone"
            : Has(text, "iPad") ? "iPad"
            : Has(text, "Android") ? "Android"
            : Has(text, "Windows") ? "Windows"
            : Has(text, "CrOS") ? "ChromeOS"
            : Has(text, "Macintosh") || Has(text, "Mac OS X") ? "Mac"
            : Has(text, "Linux") ? "Linux"
            : null;
        return (browser, system) switch
        {
            ({ } b, { } s) => $"{b} on {s}",
            ({ } b, null) => b,
            (null, { } s) => $"A browser on {s}",
            _ => "Unknown browser",
        };
    }

    private static bool Has(string text, string value) => text.Contains(value, StringComparison.Ordinal);
}
