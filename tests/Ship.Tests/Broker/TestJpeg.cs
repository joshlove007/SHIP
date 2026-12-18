namespace Ship.Tests.Broker;

/// <summary>Builds JPEG-shaped bytes: start marker, a JFIF header, a frame header with the given size, a scan and the end marker.</summary>
internal static class TestJpeg
{
    public static byte[] Create(int width, int height, int totalBytes = 2048, byte frameMarker = 0xC0)
    {
        var bytes = new List<byte> { 0xFF, 0xD8 };
        bytes.AddRange([0xFF, 0xE0, 0x00, 0x10, (byte)'J', (byte)'F', (byte)'I', (byte)'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00]);
        bytes.AddRange([0xFF, frameMarker, 0x00, 0x11, 0x08, (byte)(height >> 8), (byte)height, (byte)(width >> 8), (byte)width, 0x03,
            0x01, 0x22, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01]);
        bytes.AddRange([0xFF, 0xDA, 0x00, 0x0C, 0x03, 0x01, 0x00, 0x02, 0x11, 0x03, 0x11, 0x00, 0x3F, 0x00]);
        while (bytes.Count < totalBytes - 2)
        {
            bytes.Add(0x55);
        }

        bytes.AddRange([0xFF, 0xD9]);
        return [.. bytes];
    }

    public static byte[] Photo(int side = 512) => Create(side, side, 40_000);

    public static byte[] Thumbnail() => Create(96, 96, 4_000);
}
