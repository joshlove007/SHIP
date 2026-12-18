namespace Ship.Broker.Core.Profile;

/// <summary>Reads the dimensions of a JPEG from its frame header, without decoding it.</summary>
public static class JpegImage
{
    /// <summary>
    /// True when <paramref name="data"/> is a well-formed baseline or progressive JPEG (start marker, intact segments, a
    /// frame header before the scan, end marker last) with 1 or 3 colour components.
    /// </summary>
    public static bool TryReadSize(ReadOnlySpan<byte> data, out int width, out int height)
    {
        width = height = 0;
        if (data is not [0xFF, 0xD8, .., 0xFF, 0xD9])
        {
            return false;
        }

        var i = 2;
        while (i + 4 <= data.Length)
        {
            if (data[i] != 0xFF)
            {
                return false;
            }

            var marker = data[i + 1];
            if (marker == 0xFF)
            {
                // Fill byte before a marker.
                i++;
                continue;
            }

            i += 2;
            if (marker is 0x01 or >= 0xD0 and <= 0xD7)
            {
                // Markers without a length.
                continue;
            }

            if (marker is 0x00 or 0xD8 or 0xD9 or 0xDA)
            {
                // A scan, a second image or the end before any frame header: not a usable JPEG.
                return false;
            }

            var length = (data[i] << 8) | data[i + 1];
            if (length < 2 || i + length > data.Length)
            {
                return false;
            }

            if (marker is >= 0xC0 and <= 0xCF and not 0xC4 and not 0xC8 and not 0xCC)
            {
                return marker <= 0xC2 && TryReadFrame(data.Slice(i, length), out width, out height);
            }

            i += length;
        }

        return false;
    }

    private static bool TryReadFrame(ReadOnlySpan<byte> segment, out int width, out int height)
    {
        width = height = 0;
        // Length (2), precision (1), height (2), width (2), component count (1), then 3 bytes per component.
        if (segment.Length < 8 || segment[2] != 8)
        {
            return false;
        }

        var components = segment[7];
        if (components is not (1 or 3) || segment.Length != 8 + (3 * components))
        {
            return false;
        }

        height = (segment[3] << 8) | segment[4];
        width = (segment[5] << 8) | segment[6];
        return width > 0 && height > 0;
    }
}
