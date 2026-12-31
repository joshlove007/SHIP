namespace Ship.Channel;

/// <summary>Editing your own profile and photo.</summary>
public static class ProfileOperations
{
    /// <summary><see cref="SessionRequest"/> → <see cref="ProfileEditingOptions"/>: what the signed-in user may edit.</summary>
    public const string GetOptions = "profile.options";

    /// <summary><see cref="ProfileUpdateRequest"/> → <see cref="ProfileChangeResult"/>.</summary>
    public const string Update = "profile.update";

    /// <summary><see cref="ProfilePhotoRequest"/> → <see cref="ProfileChangeResult"/>.</summary>
    public const string SetPhoto = "profile.photo.set";

    /// <summary><see cref="SessionRequest"/> → <see cref="ProfileChangeResult"/>.</summary>
    public const string RemovePhoto = "profile.photo.remove";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to profile editing. Generic ones (invalid session, invalid request) come from <see cref="BrokerErrorCodes"/>.</summary>
public static class ProfileErrorCodes
{
    /// <summary>Changing the recovery email or mobile number needs a recent sign-in (<c>Profile:SaveMaxSignInAge</c>).</summary>
    public const string ReauthenticationRequired = "profile_reauthentication_required";

    /// <summary>The request named an attribute the broker's policy doesn't let users edit.</summary>
    public const string NotEditable = "profile_not_editable";

    /// <summary>A value failed validation; the message says which and why.</summary>
    public const string InvalidValue = "profile_invalid_value";

    /// <summary>The photo or thumbnail isn't a JPEG of the allowed size and dimensions.</summary>
    public const string InvalidPhoto = "profile_invalid_photo";

    /// <summary>Photo changes are turned off in the broker's policy.</summary>
    public const string PhotoDisabled = "profile_photo_disabled";

    /// <summary>Part of an update was written before the rest failed; reload the profile to see what changed.</summary>
    public const string PartlySaved = "profile_partly_saved";

    /// <summary>A new recovery email has to be confirmed with a code (<see cref="ContactVerificationOperations.SendProfileCode"/>) instead.</summary>
    public const string VerificationRequired = "profile_verification_required";
}

/// <summary>LDAP names of the attributes this feature writes.</summary>
public static class ProfileAttributes
{
    public const string RecoveryEmail = "otherMailbox";
    public const string Mobile = "mobile";
    public const string Photo = "jpegPhoto";
    public const string Thumbnail = "thumbnailPhoto";
}

/// <summary>What a profile photo has to be. The browser produces it; the broker checks the bytes again.</summary>
public static class ProfilePhotoLimits
{
    /// <summary>The photo is a square JPEG at most this many pixels wide.</summary>
    public const int MaxPhotoPixels = 512;

    /// <summary>Smaller than the thumbnail isn't worth storing.</summary>
    public const int MinPhotoPixels = 96;

    public const int MaxPhotoBytes = 256 * 1024;

    /// <summary>The thumbnail is exactly this square (what Outlook and Teams expect).</summary>
    public const int ThumbnailPixels = 96;

    /// <summary>Active Directory's own limit for thumbnailPhoto.</summary>
    public const int MaxThumbnailBytes = 100 * 1024;
}

/// <summary>The attributes (from <see cref="ProfileAttributes"/>) the signed-in user may edit, and whether they may change their photo.</summary>
/// <param name="VerifiesRecoveryEmail">A new recovery email is saved only after a code sent to it comes back.</param>
public sealed record ProfileEditingOptions(IReadOnlyList<string> EditableAttributes, bool PhotoEnabled, bool VerifiesRecoveryEmail = false);

/// <summary>
/// Payload of <see cref="ProfileOperations.Update"/>: new values by attribute name. An empty or null value clears the
/// attribute. Attributes not listed are left alone.
/// </summary>
public sealed record ProfileUpdateRequest(SessionRequest Session, IReadOnlyDictionary<string, string?> Values)
{
    public override string ToString() => $"{nameof(ProfileUpdateRequest)} {{ Attributes = {string.Join(", ", Values?.Keys ?? [])} }}";
}

/// <summary>Payload of <see cref="ProfileOperations.SetPhoto"/>: the photo and its thumbnail, both JPEG.</summary>
public sealed record ProfilePhotoRequest(SessionRequest Session, byte[] Photo, byte[] Thumbnail)
{
    public override string ToString() => $"{nameof(ProfilePhotoRequest)} {{ Photo = {Photo?.Length} bytes, Thumbnail = {Thumbnail?.Length} bytes }}";
}

/// <summary>The attributes that were written.</summary>
public sealed record ProfileChangeResult(IReadOnlyList<string> Changed);
