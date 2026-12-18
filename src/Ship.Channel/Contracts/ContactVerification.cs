namespace Ship.Channel;

/// <summary>
/// Confirming a new recovery email with a code before it's saved: in My profile (signed in) and during self-registration
/// (anonymous, before the account exists).
/// </summary>
public static class ContactVerificationOperations
{
    /// <summary><see cref="ContactCodeRequest"/> → <see cref="ContactCodeSent"/>: emails a code to the new address. Signed in.</summary>
    public const string SendProfileCode = "contact.profile.send";

    /// <summary><see cref="ContactConfirmRequest"/> → <see cref="ProfileChangeResult"/>: checks the code, then saves the address. Signed in.</summary>
    public const string ConfirmProfile = "contact.profile.confirm";

    /// <summary><see cref="RegistrationCodeRequest"/> → <see cref="ContactCodeSent"/>. Anonymous; the answer is the same whether or not a code went out.</summary>
    public const string SendRegistrationCode = "contact.registration.send";

    /// <summary><see cref="RegistrationConfirmRequest"/> → <see cref="RegistrationEmailProof"/>. Anonymous.</summary>
    public const string ConfirmRegistration = "contact.registration.confirm";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to confirming a recovery email.</summary>
public static class ContactVerificationErrorCodes
{
    /// <summary>The code was wrong, expired, used up, or sent for another address. All of these look the same.</summary>
    public const string InvalidCode = "contact_invalid_code";

    /// <summary>Codes can't be sent: mail isn't set up on the broker, or confirming isn't used for this flow.</summary>
    public const string Unavailable = "contact_unavailable";

    /// <summary>The mail server didn't take the code (signed-in flow only); the address may be wrong.</summary>
    public const string SendFailed = "contact_send_failed";
}

/// <summary>Payload of <see cref="ContactVerificationOperations.SendProfileCode"/>: the attribute and the new value to confirm.</summary>
public sealed record ContactCodeRequest(SessionRequest Session, string Attribute, string Value)
{
    public override string ToString() => $"{nameof(ContactCodeRequest)} {{ Attribute = {Attribute} }}";
}

/// <summary>Payload of <see cref="ContactVerificationOperations.ConfirmProfile"/>: the same attribute and value, and the code.</summary>
public sealed record ContactConfirmRequest(SessionRequest Session, string Attribute, string Value, string Code)
{
    public override string ToString() => $"{nameof(ContactConfirmRequest)} {{ Attribute = {Attribute} }}";
}

/// <summary>A code is on its way (or, for registration, would be if the address can get mail).</summary>
/// <param name="Address">The address the code went to, as the broker will save it.</param>
public sealed record ContactCodeSent(string Address, int CodeLength, TimeSpan Lifetime);

/// <summary>
/// Payload of <see cref="ContactVerificationOperations.SendRegistrationCode"/>. The code is tied to the portal session, so
/// only the browser that asked for it can use it.
/// </summary>
public sealed record RegistrationCodeRequest(string Email, string PortalSessionId)
{
    public override string ToString() => nameof(RegistrationCodeRequest);
}

/// <summary>Payload of <see cref="ContactVerificationOperations.ConfirmRegistration"/>.</summary>
public sealed record RegistrationConfirmRequest(string Email, string Code, string PortalSessionId)
{
    public override string ToString() => nameof(RegistrationConfirmRequest);
}

/// <summary>
/// Proof that the browser session read a code sent to the address. Goes back in <see cref="RegistrationRequest.EmailProof"/>,
/// works for that address and portal session only, and is used up when the account is created.
/// </summary>
public sealed record RegistrationEmailProof(string Proof, DateTimeOffset ExpiresAt)
{
    public override string ToString() => $"{nameof(RegistrationEmailProof)} {{ ExpiresAt = {ExpiresAt:O} }}";
}
