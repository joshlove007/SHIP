using Ship.Channel;

namespace Ship.Broker.Core.Sessions;

/// <summary>What a valid session ticket says: who signed in, how, and when.</summary>
/// <param name="IssuedAt">When the broker issued the ticket.</param>
/// <param name="SignedInAt">
/// When the user last proved who they are: the same as <paramref name="IssuedAt"/> for a password, the token's
/// <c>auth_time</c> for Entra ID, and null when Entra didn't say.
/// </param>
/// <param name="Amr">
/// How, in order (<see cref="Ship.Channel.AuthenticationMethodReferences"/>): <c>pwd</c> for the first proof (a password, or
/// Entra ID), then <c>otp</c> for a code from the authenticator app (or a recovery code), and <c>mfa</c> last when a second
/// factor was proven (that code, or Entra's own MFA).
/// </param>
/// <param name="ObjectGuid">The account's objectGUID when it signed in; null when unknown (an older ticket, or the lookup didn't say).</param>
/// <param name="MfaAt">When the second factor was proven; null when none was (or Entra didn't say when).</param>
/// <param name="FinishedAt">
/// When a code from the authenticator app finished a sign-in whose first proof had just been made for it; null otherwise.
/// Only the ID token's <c>auth_time</c> and <c>max_age</c> go by it (<see cref="AuthTime"/>).
/// </param>
public sealed record SessionTicket(
    string Sid,
    string SamAccountName,
    string Method,
    DateTimeOffset IssuedAt,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? SignedInAt,
    IReadOnlyList<string> Amr,
    Guid? ObjectGuid = null,
    DateTimeOffset? MfaAt = null,
    DateTimeOffset? FinishedAt = null)
{
    /// <summary>
    /// The "Confirm it's you" choices as they apply now (<see cref="SessionResolver"/> sets them on every request; they aren't
    /// part of the signed ticket). Null when the Admin section can't be used: every group then asks every time.
    /// </summary>
    public Admin.AdminPolicy? Confirm { get; init; }

    /// <summary>When this session last confirmed in SHIP's dialog (<see cref="ConfirmationStore"/>); null when it hasn't.</summary>
    public DateTimeOffset? ConfirmedAt { get; init; }

    /// <summary>What "Every time" actions have used of the session's proofs (<see cref="SessionResolver"/> sets it too).</summary>
    public ProofUse? Use { get; init; }

    /// <summary>
    /// How long a sign-in without a second factor counts for a group that follows the setting, and how long an unused confirm
    /// or sign-in waits for its one action under "Every time".
    /// </summary>
    public static readonly TimeSpan JustSignedIn = TimeSpan.FromMinutes(5);

    // The newest proof of who they are: the sign-in, or a confirm in the dialog since.
    private DateTimeOffset? ProvedAt => ConfirmedAt is { } confirmed && !(SignedInAt > confirmed) ? confirmed : SignedInAt;

    // Follow the setting: the window starts at a confirm, or at a sign-in with a second factor. A sign-in without one only
    // counts for a few minutes, so signing in again always gets someone through.
    private DateTimeOffset? FollowUntil(TimeSpan hours)
    {
        // Someone from Microsoft can't confirm here, only by signing in there again, so that sign-in counts.
        var started = HasMfa || Method == EntraSignIn.Method ? ProvedAt : ConfirmedAt;
        var window = started + hours;
        var fresh = SignedInAt + JustSignedIn;
        var until = window is null || fresh > window ? fresh : window;
        return until > ExpiresAt ? ExpiresAt : until;
    }

    /// <summary>Whether a second factor was proven for this session.</summary>
    public bool HasMfa => Amr.Contains(Ship.Channel.AuthenticationMethodReferences.MultiFactor);

    /// <summary>
    /// When the whole sign-in finished, second step included, as apps are told it (<c>auth_time</c>). An old first proof (a
    /// Microsoft single sign-on) stays old whatever follows it, and an unknown one stays unknown. SHIP's own recent sign-in
    /// rules go by <see cref="SignedInAt"/>.
    /// </summary>
    public DateTimeOffset? AuthTime => SignedInAt is null ? null : FinishedAt ?? SignedInAt;

    /// <summary>
    /// Until when the session may make <paramref name="group"/>'s changes without confirming it's them: every "sign in again" rule
    /// in SHIP ends up here. Don't ask: until the session ends. Follow: <see cref="SignedInAt"/> plus the hours, or the session's
    /// end with the switch off. Every time: <see cref="SignedInAt"/> plus <paramref name="maxAge"/>. Null when it never does (an
    /// Entra sign-in without auth_time). Never <see cref="IssuedAt"/>: an Entra single sign-on issues a fresh ticket for a sign-in
    /// that may be days old.
    /// </summary>
    public DateTimeOffset? RecentSignInUntil(ConfirmGroup group, TimeSpan maxAge) => (Confirm?.ChoiceFor(group) ?? ConfirmChoice.EveryTime) switch
    {
        ConfirmChoice.DontAsk => ExpiresAt,
        ConfirmChoice.Follow when !Confirm!.ConfirmItsYou => ExpiresAt,
        ConfirmChoice.Follow => FollowUntil(TimeSpan.FromHours(Confirm!.ConfirmEveryHours)),
        _ => EveryTimeUntil(maxAge),
    };

    // Every time: a proof is good for one action (ProofUse), and until then only for a few minutes.
    private DateTimeOffset? EveryTimeUntil(TimeSpan maxAge)
    {
        if (ProvedAt is not { } proof)
        {
            return null;
        }

        var until = Use?.Until(proof) ?? proof + (maxAge < JustSignedIn ? maxAge : JustSignedIn);
        return until > ExpiresAt ? ExpiresAt : until;
    }

    /// <summary>Whether it's confirmed at <paramref name="now"/> (see <see cref="RecentSignInUntil"/>).</summary>
    public bool IsRecentSignIn(ConfirmGroup group, TimeSpan maxAge, DateTimeOffset now)
    {
        if (RecentSignInUntil(group, maxAge) is not { } until || now > until)
        {
            return false;
        }

        if ((Confirm?.ChoiceFor(group) ?? ConfirmChoice.EveryTime) == ConfirmChoice.EveryTime && !ConfirmFlow.Reading && ProvedAt is { } proof)
        {
            Use?.Use(proof);
        }

        return true;
    }

    /// <summary>
    /// Whether the user really proved who they are within <paramref name="maxAge"/>, whatever the choices say: for making them
    /// weaker, and for choosing the admin group.
    /// </summary>
    public bool ProvedWithin(TimeSpan maxAge, DateTimeOffset now) => ProvedAt + maxAge is { } until && now <= until;

    /// <summary>
    /// Until when this session has a new step-up, whatever the choices say: a proof from the last few minutes
    /// (<see cref="JustSignedIn"/> at most) that no such change has used yet. For the changes Dock 1.6 §12.2 always asks for: which
    /// portals may show SHIP, and what they may do there. Null when there's none.
    /// </summary>
    public DateTimeOffset? NewStepUpUntil(TimeSpan maxAge)
    {
        // Without a record of what the proof was used for, it can't be told new: none.
        if (ProvedAt is not { } proof || Use is null || Use.SteppedUp(proof))
        {
            return null;
        }

        var until = proof + (maxAge < JustSignedIn ? maxAge : JustSignedIn);
        return until > ExpiresAt ? ExpiresAt : until;
    }

    /// <summary>
    /// Whether this request has a new step-up (<see cref="NewStepUpUntil"/>), to use when it makes the change that needs it
    /// (<see cref="TakeStepUp"/>). Asked before anything else in the request uses the proof.
    /// </summary>
    public bool HasNewStepUp(TimeSpan maxAge, DateTimeOffset now) => NewStepUpUntil(maxAge) is { } until && now <= until;

    /// <summary>
    /// Uses the proof as one change's new step-up, once (<see cref="ProofUse.TakeStepUp"/>), if it's still recent enough. The
    /// caller has checked <see cref="HasNewStepUp"/> first; this makes sure only one change has it.
    /// </summary>
    public bool TakeStepUp(TimeSpan maxAge, DateTimeOffset now)
    {
        if (ProvedAt is not { } proof || Use is null)
        {
            return false;
        }

        var until = proof + (maxAge < JustSignedIn ? maxAge : JustSignedIn);
        return now <= until && now <= ExpiresAt && Use.TakeStepUp(proof);
    }
}

/// <summary>A second factor a sign-in proved, for the ticket.</summary>
/// <param name="OneTimeCode">A code from the account's authenticator app (or a recovery code), as opposed to Entra's own MFA.</param>
/// <param name="ProvedAt">When it was proven; null when unknown (an Entra token without <c>auth_time</c>).</param>
/// <param name="Key">For a passkey, what's known about its key (<c>swk</c> or <c>hwk</c>); null otherwise.</param>
public sealed record SecondFactorProof(bool OneTimeCode, DateTimeOffset? ProvedAt, string? Key = null);
