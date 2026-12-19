using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Ship.Channel;
using Ship.Portal.Broker;

namespace Ship.Portal.Auth;

/// <summary>
/// Remembers which accounts signed in with this browser, in a long-lived encrypted cookie, so the broker can tell an
/// account's owner about a sign-in from a browser they haven't used before (<c>Notifications:NewSignIn</c>). The cookie holds
/// only hashes of account SIDs. A browser without it (new, or cookies cleared) counts as new. The broker decides whether a
/// notice goes out; nothing about it can hold up or fail the sign-in.
/// </summary>
internal static class KnownBrowser
{
    public const string CookieName = "ship.browser";

    /// <summary>The most accounts one browser remembers; the oldest are forgotten first.</summary>
    public const int MaxAccounts = 20;

    public static readonly TimeSpan Lifetime = TimeSpan.FromDays(400);

    private static readonly TimeSpan BrokerTimeout = TimeSpan.FromSeconds(5);
    private const string Purpose = "Ship.Portal.KnownBrowser.v1";

    /// <summary>After a sign-in finished: tells the broker when this browser is new for the account, then remembers it.</summary>
    public static async Task AfterSignInAsync(HttpContext context, SignInResult signIn, string portalSessionId)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(signIn);
        var protector = context.RequestServices.GetRequiredService<IDataProtectionProvider>().CreateProtector(Purpose);
        var known = Read(context, protector);
        var hash = Hash(signIn.Account.Sid);
        if (known.Remove(hash))
        {
            known.Insert(0, hash);
            Write(context, protector, known);
            return;
        }

        var userAgent = context.Request.Headers.UserAgent.ToString();
        var browser = new string([.. userAgent.Where(c => !char.IsControl(c)).Take(NewSignInNoticeRequest.MaxBrowserLength)]);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
        timeout.CancelAfter(BrokerTimeout);
        try
        {
            // The answer doesn't matter: the broker queues the notice if the policy asks for one.
            await context.RequestServices.GetRequiredService<BrokerClient>().CallAsync<NewSignInNoticeResult>(
                NotificationOperations.NewSignIn,
                new NewSignInNoticeRequest(new SessionRequest(signIn.Ticket, portalSessionId), browser.Length == 0 ? null : browser),
                timeout.Token,
                BrokerTimeout,
                context.Connection.RemoteIpAddress?.ToString());
        }
        catch (OperationCanceledException) when (!context.RequestAborted.IsCancellationRequested)
        {
            // The broker didn't answer in time; the sign-in goes on.
        }

        known.Insert(0, hash);
        Write(context, protector, [.. known.Take(MaxAccounts)]);
    }

    private static List<string> Read(HttpContext context, IDataProtector protector)
    {
        if (context.Request.Cookies[CookieName] is not { Length: > 0 and <= 4096 } cookie)
        {
            return [];
        }

        try
        {
            return JsonSerializer.Deserialize<List<string>>(protector.Unprotect(cookie))?.Where(entry => entry is { Length: > 0 and <= 64 }).Take(MaxAccounts).ToList() ?? [];
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException or FormatException)
        {
            // Unreadable (keys rotated away, tampered with): this browser counts as new.
            return [];
        }
    }

    private static void Write(HttpContext context, IDataProtector protector, List<string> known) =>
        context.Response.Cookies.Append(CookieName, protector.Protect(JsonSerializer.Serialize(known)), new CookieOptions
        {
            HttpOnly = true,
            Secure = context.Request.IsHttps,
            SameSite = SameSiteMode.Lax,
            IsEssential = true,
            Path = "/",
            MaxAge = Lifetime,
        });

    private static string Hash(string sid) =>
        Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(sid.ToUpperInvariant())).AsSpan(0, 16));
}
