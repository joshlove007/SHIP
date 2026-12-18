namespace Ship.Broker.Core.Profile;

/// <summary>Reads the dimensions of a JPEG from its frame header, without decoding it.</summary>
public static class JpegImage
{
    /// <summary>
    /// True when <paramref name="data"/> is a well-formed baseline or progressive JPEG with 1 or 3 colour components: start
    /// marker, intact segments, exactly one frame header, at least one scan with its entropy-coded data, and the end marker
    /// as the last two bytes (nothing hidden after it, no second image).
    /// </summary>
    public static bool TryReadSize(ReadOnlySpan<byte> data, out int width, out int height)
    {
        width = height = 0;
        if (data is not [0xFF, 0xD8, ..])
        {
            return false;
        }

        int frameWidth = 0, frameHeight = 0;
        var scans = 0;
        var i = 2;
        while (i < data.Length)
        {
            if (data[i] != 0xFF)
            {
                return false;
            }

            // Fill bytes before a marker.
            while (i + 1 < data.Length && data[i + 1] == 0xFF)
            {
                i++;
            }

            if (i + 1 >= data.Length)
            {
                return false;
            }

            var marker = data[i + 1];
            i += 2;
            if (marker == 0xD9)
            {
                if (frameWidth == 0 || scans == 0 || i != data.Length)
                {
                    return false;
                }

                (width, height) = (frameWidth, frameHeight);
                return true;
            }

            if (marker is 0x01 or >= 0xD0 and <= 0xD7)
            {
                // Markers without a length.
                continue;
            }

            if (marker is 0x00 or 0xD8 || i + 2 > data.Length)
            {
                return false;
            }

            var length = (data[i] << 8) | data[i + 1];
            if (length < 2 || i + length > data.Length)
            {
                return false;
            }

            if (marker is >= 0xC0 and <= 0xCF and not 0xC4 and not 0xC8 and not 0xCC)
            {
                if (frameWidth != 0 || marker > 0xC2 || !TryReadFrame(data.Slice(i, length), out frameWidth, out frameHeight))
                {
                    return false;
                }
            }
            else if (marker == 0xDA)
            {
                if (frameWidth == 0)
                {
                    return false;
                }

                // Skip the entropy-coded data: it ends at the first 0xFF that isn't a stuffed zero or a restart marker.
                i += length;
                while (i + 1 < data.Length && !(data[i] == 0xFF && data[i + 1] is not 0x00 and not (>= 0xD0 and <= 0xD7)))
                {
                    i++;
                }

                if (i + 1 >= data.Length)
                {
                    return false;
                }

                scans++;
                continue;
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
