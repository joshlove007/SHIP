namespace Ship.Channel;

/// <summary>
/// Passkeys (WebAuthn) in My profile. The broker makes each challenge, checks the browser's answer and keeps the public
/// keys; the portal only passes them on. The site they're made for comes from the broker's settings, never from a request.
/// </summary>
public static class PasskeyOperations
{
    /// <summary><see cref="SessionRequest"/> → <see cref="PasskeyStatus"/>.</summary>
    public const string Mine = "passkey.mine";

    /// <summary><see cref="SessionRequest"/> → <see cref="PasskeySetup"/>: what the browser needs to make one. Needs a recent sign-in.</summary>
    public const string BeginAdd = "passkey.add.begin";

    /// <summary><see cref="PasskeyAddRequest"/> → <see cref="PasskeyStatus"/>: saves it once the browser's answer checks out.</summary>
    public const string CompleteAdd = "passkey.add.complete";

    /// <summary>
    /// <see cref="PasskeyRemoveRequest"/> → <see cref="PasskeyStatus"/>. Needs a recent sign-in, and for a passkey that counts at
    /// sign-in, a session that proved a second factor.
    /// </summary>
    public const string Remove = "passkey.remove";

    /// <summary>
    /// <see cref="AuthenticatorChallengeRequest"/> → <see cref="PasskeySetup"/>: for a sign-in waiting for its second step that
    /// offers a passkey (<see cref="AuthenticatorChallenge.PasskeyAllowed"/>), what the browser needs to use one. Anonymous: the
    /// challenge is the proof that the first step checked out.
    /// </summary>
    public const string SignInBegin = "passkey.signIn.begin";

    /// <summary>
    /// <see cref="PasskeySignInRequest"/> → <see cref="SignInResult"/>: finishes that sign-in once the passkey's answer checks
    /// out. Wrong answers count against the same limits as wrong codes.
    /// </summary>
    public const string SignInVerify = "passkey.signIn.verify";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to passkeys. Generic ones come from <see cref="BrokerErrorCodes"/>.</summary>
public static class PasskeyErrorCodes
{
    /// <summary>Passkeys are turned off, or the site address isn't set.</summary>
    public const string Disabled = "passkey_disabled";

    /// <summary>The change needs a more recent sign-in.</summary>
    public const string ReauthenticationRequired = "passkey_reauth_required";

    /// <summary>The account has a second factor, so adding a passkey needs a session that proved one.</summary>
    public const string SecondFactorRequired = "passkey_second_factor_required";

    /// <summary>The browser's answer didn't check out, or the setup expired. Start again.</summary>
    public const string NotAccepted = "passkey_not_accepted";

    /// <summary>The account has as many passkeys as it may.</summary>
    public const string TooMany = "passkey_too_many";

    /// <summary>The broker couldn't read or save the passkeys.</summary>
    public const string Unavailable = "passkey_unavailable";
}

/// <param name="Name">What the person called it.</param>
/// <param name="Synced">The key can be synced to their other devices.</param>
/// <param name="Works">False when it was made for another site address, so browsers won't use it any more.</param>
/// <param name="CountsAtSignIn">
/// It can be used instead of the authenticator code at sign-in: it was added from a session that proved a second factor.
/// </param>
public sealed record PasskeyItem(string Id, string Name, DateTimeOffset CreatedAt, DateTimeOffset? LastUsedAt, bool Synced, bool Works, bool CountsAtSignIn = false);

/// <summary>The signed-in user's passkeys.</summary>
/// <param name="ChangesAllowedUntil">Until when this session may add or remove one; null when it has to sign in again first.</param>
public sealed record PasskeyStatus(bool Enabled, IReadOnlyList<PasskeyItem> Items, DateTimeOffset? ChangesAllowedUntil);

/// <param name="OptionsJson">The WebAuthn creation options, for <c>navigator.credentials.create</c>.</param>
public sealed record PasskeySetup(string OptionsJson);

/// <param name="ResponseJson">The browser's new credential, as JSON.</param>
public sealed record PasskeyAddRequest(SessionRequest Session, string Name, string ResponseJson)
{
    public const int MaxNameLength = 50;

    public override string ToString() => nameof(PasskeyAddRequest);
}

public sealed record PasskeyRemoveRequest(SessionRequest Session, string Id)
{
    public override string ToString() => nameof(PasskeyRemoveRequest);
}

/// <param name="ResponseJson">The browser's answer from <c>navigator.credentials.get</c>, as JSON.</param>
public sealed record PasskeySignInRequest(string Challenge, string PortalSessionId, string ResponseJson)
{
    public override string ToString() => nameof(PasskeySignInRequest);
}
