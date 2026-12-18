namespace Ship.Broker.Core.DirectoryText;

/// <summary>Turns a photo attribute (jpegPhoto, thumbnailPhoto) into something the portal can show.</summary>
public static class PhotoData
{
    /// <summary>Larger photos aren't sent to the portal; they're shown as initials instead.</summary>
    public const int MaxBytes = 2 * 1024 * 1024;

    public static string? ToDataUrl(ReadOnlySpan<byte> photo)
    {
        if (photo.IsEmpty || photo.Length > MaxBytes)
        {
            return null;
        }

        var type = photo switch
        {
            [0x89, 0x50, 0x4E, 0x47, ..] => "image/png",
            [0x47, 0x49, 0x46, ..] => "image/gif",
            _ => "image/jpeg",
        };
        return $"data:{type};base64,{Convert.ToBase64String(photo)}";
    }
}
