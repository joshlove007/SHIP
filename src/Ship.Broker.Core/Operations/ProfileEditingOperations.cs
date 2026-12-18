using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Channel;
using Ship.Core.Profile;

namespace Ship.Broker.Core.Operations;

/// <summary>
/// Writes to the signed-in user's own entry: as the user first, and with the broker's rights only for attributes in
/// <see cref="ProfilePolicy.BrokerWritableAttributes"/> that the user isn't allowed to write. The object is always the
/// account behind the session; nothing in a request can point a write elsewhere.
/// </summary>
public sealed partial class ProfileWriter(IProfileEditingDirectory directory, IOptions<ProfilePolicy> policy, ILogger<ProfileWriter> logger)
{
    public async Task<ProfileWriteOutcome> WriteAsync(DirectoryAccount account, IReadOnlyList<AttributeChange> changes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(changes);
        var outcome = await directory.WriteOwnAttributesAsync(account, changes, WriteAs.User, cancellationToken);
        if (outcome != DirectoryWriteOutcome.InsufficientRights)
        {
            return Finish(account, changes, outcome, WriteAs.User);
        }

        // AD doesn't say which attribute was the problem, so split by what the broker may write on the user's behalf.
        var brokerWritable = policy.Value.BrokerWritable;
        var forBroker = changes.Where(change => brokerWritable.Contains(change.Attribute)).ToList();
        var userOnly = changes.Where(change => !brokerWritable.Contains(change.Attribute)).ToList();
        if (forBroker.Count == 0)
        {
            return Finish(account, changes, outcome, WriteAs.User);
        }

        if (userOnly.Count > 0)
        {
            // Nothing has been written yet, so if these fail too the whole request is refused with nothing changed.
            outcome = await directory.WriteOwnAttributesAsync(account, userOnly, WriteAs.User, cancellationToken);
            if (outcome != DirectoryWriteOutcome.Written)
            {
                return Finish(account, userOnly, outcome, WriteAs.User);
            }

            LogWritten(logger, account.SamAccountName, userOnly);
        }

        outcome = await directory.WriteOwnAttributesAsync(account, forBroker, WriteAs.Broker, cancellationToken);
        if (outcome != DirectoryWriteOutcome.Written)
        {
            return Finish(account, forBroker, outcome, WriteAs.Broker);
        }

        LogWroteWithBrokerRights(logger, account.SamAccountName, forBroker);
        return ProfileWriteOutcome.Written;
    }

    private ProfileWriteOutcome Finish(DirectoryAccount account, IReadOnlyList<AttributeChange> changes, DirectoryWriteOutcome outcome, WriteAs writeAs)
    {
        switch (outcome)
        {
            case DirectoryWriteOutcome.Written:
                LogWritten(logger, account.SamAccountName, changes);
                return ProfileWriteOutcome.Written;
            case DirectoryWriteOutcome.InsufficientRights:
                LogRefused(logger, account.SamAccountName, changes, writeAs == WriteAs.User
                    ? "the account may not write them and they aren't in Profile:BrokerWritableAttributes"
                    : "the broker itself lacks the rights");
                return ProfileWriteOutcome.Denied;
            default:
                LogRefused(logger, account.SamAccountName, changes, "the directory refused the values");
                return ProfileWriteOutcome.Refused;
        }
    }

    [LoggerMessage(EventId = 5001, Level = LogLevel.Information, Message = "{Account} updated their own {Attributes}.")]
    private static partial void LogWritten(ILogger logger, string account, IEnumerable<AttributeChange> attributes);

    [LoggerMessage(EventId = 5002, Level = LogLevel.Information, Message = "{Account} can't write {Attributes} themselves, so the broker wrote them with its own rights (Profile:BrokerWritableAttributes).")]
    private static partial void LogWroteWithBrokerRights(ILogger logger, string account, IEnumerable<AttributeChange> attributes);

    [LoggerMessage(EventId = 5003, Level = LogLevel.Warning, Message = "Profile change of {Attributes} refused for {Account}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, IEnumerable<AttributeChange> attributes, string reason);
}

public enum ProfileWriteOutcome
{
    Written,
    Denied,
    Refused,
}

/// <summary>Turns a <see cref="ProfileWriteOutcome"/> into the answer for the portal.</summary>
internal static class ProfileResponses
{
    public static BrokerResponse From(BrokerRequest request, ProfileWriteOutcome outcome, IEnumerable<AttributeChange> changes) => outcome switch
    {
        ProfileWriteOutcome.Written => BrokerResponse.Ok(request.Id, new ProfileChangeResult([.. changes.Select(change => change.Attribute)])),
        ProfileWriteOutcome.Denied => BrokerResponse.Fail(request.Id, BrokerErrorCodes.Denied,
            "Your account isn't allowed to change this. Ask an administrator."),
        _ => BrokerResponse.Fail(request.Id, ProfileErrorCodes.InvalidValue, "The directory didn't accept that value."),
    };
}

/// <summary><see cref="ProfileOperations.GetOptions"/>: which fields the signed-in user may edit.</summary>
public sealed class ProfileOptionsOperation(SessionResolver sessions, IOptions<ProfilePolicy> policy) : IBrokerOperation
{
    public string Name => ProfileOperations.GetOptions;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveAsync(input, cancellationToken) is null)
        {
            return SessionResolver.InvalidSession(request);
        }

        var editable = policy.Value.Editable;
        return BrokerResponse.Ok(request.Id, new ProfileEditingOptions(
            [.. ProfileFields.All.Where(field => editable.Contains(field.Attribute)).Select(field => field.Attribute)],
            policy.Value.PhotoEnabled));
    }
}

/// <summary><see cref="ProfileOperations.Update"/>: changes allow-listed attributes on the signed-in user's own entry.</summary>
public sealed partial class ProfileUpdateOperation(
    SessionResolver sessions, ProfileWriter writer, IOptions<ProfilePolicy> policy, ILogger<ProfileUpdateOperation> logger) : IBrokerOperation
{
    public string Name => ProfileOperations.Update;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<ProfileUpdateRequest>(request, out var input) ||
            input.Values is not { Count: > 0 } values ||
            values.Count > ProfileFields.All.Count)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveAsync(input.Session, cancellationToken) is not { } account)
        {
            return SessionResolver.InvalidSession(request);
        }

        var editable = policy.Value.Editable;
        var changes = new List<AttributeChange>();
        foreach (var (attribute, value) in values)
        {
            // Only attributes that are both allowed by policy and known (so they have validation) can be written.
            if (ProfileFields.Find(attribute) is not { } field || !editable.Contains(field.Attribute))
            {
                LogUpdateRefused(logger, account.SamAccountName, attribute.Length > 64 ? attribute[..64] : attribute, "not editable");
                return BrokerResponse.Fail(request.Id, ProfileErrorCodes.NotEditable, "That detail can't be changed here.");
            }

            if (changes.Any(change => change.Attribute == field.Attribute))
            {
                return BrokerRequests.InvalidRequest(request);
            }

            var check = ProfileFields.Check(field, value);
            if (!check.IsValid)
            {
                return BrokerResponse.Fail(request.Id, ProfileErrorCodes.InvalidValue, $"{field.Label}: {check.Error}");
            }

            // When recovery email verification arrives with the mail feature, a new otherMailbox is held back here and
            // a code is sent to it instead; it's written only once the code comes back.
            changes.Add(new AttributeChange(field.Attribute, Text: check.Value));
        }

        return ProfileResponses.From(request, await writer.WriteAsync(account, changes, cancellationToken), changes);
    }

    [LoggerMessage(EventId = 5004, Level = LogLevel.Warning, Message = "Profile update refused for {Account}: {Attribute} is {Reason}.")]
    private static partial void LogUpdateRefused(ILogger logger, string account, string attribute, string reason);
}

/// <summary><see cref="ProfileOperations.SetPhoto"/>: replaces the signed-in user's photo and thumbnail after checking both are real JPEGs.</summary>
public sealed partial class ProfilePhotoSetOperation(
    SessionResolver sessions, ProfileWriter writer, IOptions<ProfilePolicy> policy, ILogger<ProfilePhotoSetOperation> logger) : IBrokerOperation
{
    public string Name => ProfileOperations.SetPhoto;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<ProfilePhotoRequest>(request, out var input) || input.Photo is null || input.Thumbnail is null)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveAsync(input.Session, cancellationToken) is not { } account)
        {
            return SessionResolver.InvalidSession(request);
        }

        if (!policy.Value.PhotoEnabled)
        {
            return ProfilePhotos.Disabled(request);
        }

        if (CheckPhotos(input.Photo, input.Thumbnail) is { } problem)
        {
            LogPhotoRefused(logger, account.SamAccountName, problem);
            return BrokerResponse.Fail(request.Id, ProfileErrorCodes.InvalidPhoto, problem);
        }

        AttributeChange[] changes =
        [
            new(ProfileAttributes.Photo, Binary: input.Photo),
            new(ProfileAttributes.Thumbnail, Binary: input.Thumbnail),
        ];
        return ProfileResponses.From(request, await writer.WriteAsync(account, changes, cancellationToken), changes);
    }

    /// <summary>Null when both images are acceptable, otherwise what's wrong (safe to show the user).</summary>
    internal static string? CheckPhotos(byte[] photo, byte[] thumbnail)
    {
        if (photo.Length > ProfilePhotoLimits.MaxPhotoBytes || !JpegImage.TryReadSize(photo, out var width, out var height))
        {
            return $"The photo has to be a JPEG of at most {ProfilePhotoLimits.MaxPhotoBytes / 1024} KB.";
        }

        if (width != height || width is < ProfilePhotoLimits.MinPhotoPixels or > ProfilePhotoLimits.MaxPhotoPixels)
        {
            return $"The photo has to be square, from {ProfilePhotoLimits.MinPhotoPixels} to {ProfilePhotoLimits.MaxPhotoPixels} pixels wide.";
        }

        if (thumbnail.Length > ProfilePhotoLimits.MaxThumbnailBytes ||
            !JpegImage.TryReadSize(thumbnail, out width, out height) ||
            width != ProfilePhotoLimits.ThumbnailPixels || height != ProfilePhotoLimits.ThumbnailPixels)
        {
            return $"The thumbnail has to be a {ProfilePhotoLimits.ThumbnailPixels}x{ProfilePhotoLimits.ThumbnailPixels} JPEG of at most {ProfilePhotoLimits.MaxThumbnailBytes / 1024} KB.";
        }

        return null;
    }

    [LoggerMessage(EventId = 5005, Level = LogLevel.Warning, Message = "Photo upload refused for {Account}: {Reason}")]
    private static partial void LogPhotoRefused(ILogger logger, string account, string reason);
}

/// <summary><see cref="ProfileOperations.RemovePhoto"/>: clears the signed-in user's photo and thumbnail.</summary>
public sealed class ProfilePhotoRemoveOperation(SessionResolver sessions, ProfileWriter writer, IOptions<ProfilePolicy> policy) : IBrokerOperation
{
    public string Name => ProfileOperations.RemovePhoto;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveAsync(input, cancellationToken) is not { } account)
        {
            return SessionResolver.InvalidSession(request);
        }

        if (!policy.Value.PhotoEnabled)
        {
            return ProfilePhotos.Disabled(request);
        }

        AttributeChange[] changes = [new(ProfileAttributes.Photo), new(ProfileAttributes.Thumbnail)];
        return ProfileResponses.From(request, await writer.WriteAsync(account, changes, cancellationToken), changes);
    }
}

internal static class ProfilePhotos
{
    public static BrokerResponse Disabled(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, ProfileErrorCodes.PhotoDisabled, "Changing your photo is turned off for this domain.");
}
