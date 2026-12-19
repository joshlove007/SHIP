namespace Ship.Channel;

/// <summary>
/// Security notices the portal asks for. Every other notice (password changed, authenticator added, ...) is sent by the
/// broker on its own when the change happens; this one needs the portal, because only the browser knows it's new.
/// </summary>
public static class NotificationOperations
{
    /// <summary>
    /// <see cref="NewSignInNoticeRequest"/> → <see cref="NewSignInNoticeResult"/>: someone just signed in from a browser this
    /// portal hasn't seen the account in. The broker tells the account's owner if the policy asks for it.
    /// </summary>
    public const string NewSignIn = "notifications.new-sign-in";
}

/// <summary>Payload of <see cref="NotificationOperations.NewSignIn"/>, sent right after a sign-in finished.</summary>
/// <param name="Browser">The browser's User-Agent header; the broker only takes the browser and system names from it.</param>
public sealed record NewSignInNoticeRequest(SessionRequest Session, string? Browser = null)
{
    public const int MaxBrowserLength = 512;

    public override string ToString() => nameof(NewSignInNoticeRequest);
}

/// <summary>The broker took the request. Whether a notice goes out (setting, mail, hourly limits) isn't said.</summary>
public sealed record NewSignInNoticeResult(bool Accepted = true);
