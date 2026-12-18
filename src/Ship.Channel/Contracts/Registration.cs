namespace Ship.Channel;

/// <summary>Self-registration: an anonymous visitor creates their own account, with names the broker generates.</summary>
public static class RegistrationOperations
{
    /// <summary>No payload → <see cref="RegistrationSettings"/>. Anonymous.</summary>
    public const string GetSettings = "registration.settings";

    /// <summary><see cref="RegistrationRequest"/> → <see cref="RegistrationResult"/>. Anonymous.</summary>
    public const string Register = "registration.create";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to self-registration. Generic ones (invalid session, invalid request) come from <see cref="BrokerErrorCodes"/>.</summary>
public static class RegistrationErrorCodes
{
    /// <summary>Self-registration is turned off (or not fully configured) on the broker.</summary>
    public const string Disabled = "registration_disabled";

    /// <summary>One or more fields are missing or invalid; the message names them.</summary>
    public const string InvalidFields = "registration_invalid_fields";

    /// <summary>No free login could be found for this name.</summary>
    public const string NameUnavailable = "registration_name_unavailable";

    /// <summary>The broker-wide limit on new accounts per hour was reached.</summary>
    public const string RateLimited = "registration_rate_limited";

    /// <summary>The recovery email has to be confirmed with a code first, and the request had no valid proof for it.</summary>
    public const string EmailNotVerified = "registration_email_not_verified";
}

/// <summary>Whether self-registration is offered, and what the portal needs to describe it.</summary>
/// <param name="UpnSuffix">The domain new accounts sign in with (for example <c>example.com</c>); null when disabled.</param>
/// <param name="VerifiesRecoveryEmail">The recovery email has to be confirmed with a code before the account is created.</param>
public sealed record RegistrationSettings(bool Enabled, string? UpnSuffix, bool RequiresApproval, bool VerifiesRecoveryEmail = false);

/// <summary>
/// Payload of <see cref="RegistrationOperations.Register"/>: what a person types into the registration form. There is
/// deliberately nothing here for the login, email address, display name, OU, groups or account flags; the broker
/// generates or decides all of those.
/// </summary>
/// <param name="EmailProof">
/// When the broker confirms recovery emails: the <see cref="RegistrationEmailProof.Proof"/> for <paramref name="RecoveryEmail"/>.
/// </param>
/// <param name="PortalSessionId">The portal session the proof was issued to.</param>
public sealed record RegistrationRequest(
    string GivenName,
    string? Initials,
    string Surname,
    string RecoveryEmail,
    string MobilePhone,
    string StreetAddress,
    string City,
    string State,
    string PostalCode,
    string Country,
    string Password,
    string? EmailProof = null,
    string? PortalSessionId = null)
{
    // Records print every property by default; the password must never reach a log line.
    public override string ToString() => $"{nameof(RegistrationRequest)} {{ GivenName = {GivenName}, Surname = {Surname} }}";
}

/// <summary>The account the broker created.</summary>
/// <param name="PendingApproval">True when the account was left disabled until an administrator approves it.</param>
public sealed record RegistrationResult(string SamAccountName, string UserPrincipalName, string DisplayName, bool PendingApproval);
