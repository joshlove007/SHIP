using Ship.Channel;

namespace Ship.Tests.Channel;

public class EnrollmentTokenTests
{
    private const string Fingerprint = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";

    [Fact]
    public void Round_trips_through_the_command_line_text()
    {
        var token = new EnrollmentToken(new Uri("wss://192.168.0.113:21444/broker/channel"), Fingerprint, "c0de");

        var decoded = EnrollmentToken.Decode("  " + token.Encode() + " ");

        Assert.Equal(token, decoded);
    }

    [Theory]
    [InlineData("")]
    [InlineData("hello")]
    [InlineData("SHIP1.!!!not-base64!!!")]
    [InlineData("SHIP1.e30")]
    public void Rejects_text_that_is_not_a_token(string text)
    {
        Assert.Throws<FormatException>(() => EnrollmentToken.Decode(text));
    }

    [Fact]
    public void Rejects_tokens_that_would_connect_without_tls_or_without_a_pin()
    {
        var plain = new EnrollmentToken(new Uri("ws://192.168.0.113:8443/broker/channel"), Fingerprint, "c0de").Encode();
        var unpinned = new EnrollmentToken(new Uri("wss://192.168.0.113:8443/broker/channel"), "not-a-fingerprint", "c0de").Encode();

        Assert.Throws<FormatException>(() => EnrollmentToken.Decode(plain));
        Assert.Throws<FormatException>(() => EnrollmentToken.Decode(unpinned));
    }

    [Theory]
    [InlineData("01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef")]
    [InlineData("0123 4567 89AB CDEF 0123 4567 89AB CDEF 0123 4567 89AB CDEF 0123 4567 89AB CDEF")]
    public void Fingerprints_are_normalized_from_common_formats(string input)
    {
        Assert.Equal(Fingerprint, CertificateFingerprint.Normalize(input));
    }
}
