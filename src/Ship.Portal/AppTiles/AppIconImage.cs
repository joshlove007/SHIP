using System.Buffers.Binary;
using Ship.Broker.Core.Profile;

namespace Ship.Portal.AppTiles;

/// <summary>
/// Which app icons the portal keeps: small PNG, ICO, JPEG and WebP images whose structure checks out, and SVGs rebuilt by
/// <see cref="SvgSanitizer"/>. Anything else is refused, whatever its file name or the server said it was.
/// </summary>
internal static class AppIconImage
{
    public const int MaxBytes = 128 * 1024;
    public const int MaxSide = 1024;
    private const int MaxIcoImages = 64;

    private static ReadOnlySpan<byte> PngSignature => [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];

    /// <summary>The bytes to store and their extension, or why the image can't be used.</summary>
    public static (byte[]? Content, string? Extension, string? Problem) Check(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (data.Length == 0)
        {
            return (null, null, "The file is empty.");
        }

        if (data.Length > MaxBytes)
        {
            return (null, null, $"The icon is too large. It can be at most {MaxBytes / 1024} KB.");
        }

        var span = data.AsSpan();
        if (span.StartsWith(PngSignature))
        {
            return IsPng(span) ? (data, "png", null) : (null, null, $"This PNG can't be read, or it's larger than {MaxSide}×{MaxSide} pixels.");
        }

        if (span.StartsWith((ReadOnlySpan<byte>)[0x00, 0x00, 0x01, 0x00]))
        {
            return IsIco(span) ? (data, "ico", null) : (null, null, "This icon file can't be read.");
        }

        if (span.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xD8, 0xFF]))
        {
            return JpegImage.TryReadSize(span, out _, out _) ? (data, "jpg", null) : (null, null, "This JPEG can't be read.");
        }

        if (span.Length >= 12 && span[..4].SequenceEqual("RIFF"u8) && span[8..12].SequenceEqual("WEBP"u8))
        {
            return IsWebP(span) ? (data, "webp", null) : (null, null, "This WebP image can't be read.");
        }

        if (SvgSanitizer.Sanitize(data) is { } svg)
        {
            return svg.Length > MaxBytes ? (null, null, $"The icon is too large. It can be at most {MaxBytes / 1024} KB.") : (svg, "svg", null);
        }

        return (null, null, "Choose a PNG or SVG image (ICO, JPEG and WebP work too).");
    }

    // The signature, an IHDR of sensible size first, then whole chunks up to IEND, nothing cut off.
    private static bool IsPng(ReadOnlySpan<byte> data)
    {
        var offset = PngSignature.Length;
        var first = true;
        while (offset + 12 <= data.Length)
        {
            var length = (long)BinaryPrimitives.ReadUInt32BigEndian(data[offset..]);
            var type = data.Slice(offset + 4, 4);
            if (offset + 12 + length > data.Length)
            {
                return false;
            }

            if (first)
            {
                if (!type.SequenceEqual("IHDR"u8) || length != 13)
                {
                    return false;
                }

                var width = BinaryPrimitives.ReadUInt32BigEndian(data[(offset + 8)..]);
                var height = BinaryPrimitives.ReadUInt32BigEndian(data[(offset + 12)..]);
                if (width is 0 or > MaxSide || height is 0 or > MaxSide)
                {
                    return false;
                }

                first = false;
            }
            else if (type.SequenceEqual("IEND"u8))
            {
                // Nothing may follow: a PNG with something else stuck on the end could be read as another type.
                return offset + 12 + length == data.Length;
            }

            offset += (int)(12 + length);
        }

        return false;
    }

    // The RIFF header covering exactly the file, then whole, padded chunks ending exactly at its end: a lone VP8 or VP8L
    // image, or a VP8X header followed by one (or by animation frames that each hold one).
    private static bool IsWebP(ReadOnlySpan<byte> data)
    {
        if ((long)BinaryPrimitives.ReadUInt32LittleEndian(data[4..8]) + 8 != data.Length ||
            !TryReadChunk(data, 12, out var type, out var payload, out var offset))
        {
            return false;
        }

        if (!type.SequenceEqual("VP8X"u8))
        {
            // The simple format: the image is the only chunk.
            return IsImageChunk(type, payload) && offset == data.Length;
        }

        if (payload.Length < 10)
        {
            return false;
        }

        var image = false;
        while (offset < data.Length)
        {
            if (!TryReadChunk(data, offset, out type, out var chunk, out offset))
            {
                return false;
            }

            image |= IsImageChunk(type, chunk) || (type.SequenceEqual("ANMF"u8) && IsFrame(chunk));
        }

        return image && offset == data.Length;
    }

    // One chunk at `offset`: its type, its content, and where the next one starts (chunks are padded to an even size).
    private static bool TryReadChunk(ReadOnlySpan<byte> data, int offset, out ReadOnlySpan<byte> type, out ReadOnlySpan<byte> payload, out int next)
    {
        type = payload = default;
        next = offset;
        if ((long)offset + 8 > data.Length)
        {
            return false;
        }

        var size = (long)BinaryPrimitives.ReadUInt32LittleEndian(data[(offset + 4)..]);
        var end = offset + 8 + size + (size & 1);
        if (end > data.Length)
        {
            return false;
        }

        type = data.Slice(offset, 4);
        payload = data.Slice(offset + 8, (int)size);
        next = (int)end;
        return true;
    }

    private static bool IsImageChunk(ReadOnlySpan<byte> type, ReadOnlySpan<byte> payload)
    {
        if (type.SequenceEqual("VP8 "u8))
        {
            if (payload.Length < 10)
            {
                return false;
            }

            // The frame tag: a key frame of a known version that's shown, with its whole first partition after the header;
            // then the start code, and a width and height that aren't zero.
            var tag = payload[0] | (payload[1] << 8) | (payload[2] << 16);
            return (tag & 1) == 0 && ((tag >> 1) & 7) <= 3 && ((tag >> 4) & 1) == 1 && 10 + (tag >> 5) <= payload.Length &&
                   payload[3..6].SequenceEqual((ReadOnlySpan<byte>)[0x9D, 0x01, 0x2A]) &&
                   (BinaryPrimitives.ReadUInt16LittleEndian(payload[6..]) & 0x3FFF) != 0 &&
                   (BinaryPrimitives.ReadUInt16LittleEndian(payload[8..]) & 0x3FFF) != 0;
        }

        // The signature, the size and flags with version 0, and some image data after them.
        return type.SequenceEqual("VP8L"u8) && payload.Length > 5 && payload[0] == 0x2F && payload[4] >> 5 == 0;
    }

    // An animation frame: its 16-byte header, then whole chunks filling it, one of them an image.
    private static bool IsFrame(ReadOnlySpan<byte> payload)
    {
        var offset = 16;
        var image = false;
        while (offset < payload.Length)
        {
            if (!TryReadChunk(payload, offset, out var type, out var chunk, out offset))
            {
                return false;
            }

            image |= IsImageChunk(type, chunk);
        }

        return image && offset == payload.Length;
    }

    // The ICONDIR header and its entries, each pointing at a PNG or a bitmap inside the file.
    private static bool IsIco(ReadOnlySpan<byte> data)
    {
        if (data.Length < 6)
        {
            return false;
        }

        var count = BinaryPrimitives.ReadUInt16LittleEndian(data[4..]);
        var headerEnd = 6L + (16L * count);
        if (count is 0 or > MaxIcoImages || headerEnd > data.Length)
        {
            return false;
        }

        for (var i = 0; i < count; i++)
        {
            var entry = data.Slice(6 + (16 * i), 16);
            var size = (long)BinaryPrimitives.ReadUInt32LittleEndian(entry[8..]);
            var offset = (long)BinaryPrimitives.ReadUInt32LittleEndian(entry[12..]);
            if (size < 8 || offset < headerEnd || offset + size > data.Length)
            {
                return false;
            }

            var image = data.Slice((int)offset, (int)size);
            var isBitmap = BinaryPrimitives.ReadUInt32LittleEndian(image) == 40;
            if (!image.StartsWith(PngSignature) && !isBitmap)
            {
                return false;
            }
        }

        return true;
    }

    public static string ContentType(string extension) => extension switch
    {
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "jpg" => "image/jpeg",
        "webp" => "image/webp",
        _ => "application/octet-stream",
    };
}
