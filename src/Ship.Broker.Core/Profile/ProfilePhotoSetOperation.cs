using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Profile;

/// <summary><see cref="ProfileOperations.SetPhoto"/>: replaces the signed-in user's photo and thumbnail after checking both are real JPEGs.</summary>
public sealed partial class ProfilePhotoSetOperation(
    SessionResolver sessions, ProfileWriter writer, IOptionsMonitor<ProfilePolicy> policy, ILogger<ProfilePhotoSetOperation> logger) : IDirectoryWriteOperation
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

        if (!policy.CurrentValue.PhotoEnabled)
        {
            return ProfileResponses.PhotoDisabled(request);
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
        return ProfileResponses.From(request, (await writer.WriteAsync(account, changes, cancellationToken)).Outcome, changes);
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
