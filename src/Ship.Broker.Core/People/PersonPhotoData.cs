namespace Ship.Broker.Core.People;

/// <summary>A person's photo attributes (thumbnailPhoto and jpegPhoto), either of which may be missing.</summary>
public sealed record PersonPhotoData(PersonEntry Person, byte[]? Thumbnail, byte[]? Photo);
