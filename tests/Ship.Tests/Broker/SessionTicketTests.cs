using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Sessions;

namespace Ship.Tests.Broker;

public class SessionTicketTests
{
    private const string PortalSession = "portal-session-0123456789";
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 17, 12, 0, 0, TimeSpan.Zero));
    private readonly EphemeralTicketKey _key = new();

    [Fact]
    public void A_ticket_validates_until_it_expires()
    {
        var service = new SessionTicketService(_key, _time);
        var (ticket, expires) = service.Issue(FakeDirectory.Josh, PortalSession, "password");

        var session = service.Validate(ticket, PortalSession);
        Assert.NotNull(session);
        Assert.Equal(FakeDirectory.Josh.Sid, session.Sid);
        Assert.Equal(expires, session.ExpiresAt);

        _time.Advance(SessionTicketService.Lifetime);
        Assert.Null(service.Validate(ticket, PortalSession));
    }

    [Fact]
    public void Tickets_from_another_key_or_with_a_changed_payload_are_rejected()
    {
        var service = new SessionTicketService(_key, _time);
        var (ticket, _) = service.Issue(FakeDirectory.Josh, PortalSession, "password");
        var parts = ticket.Split('.');
        var forgedPayload = parts[1][..^2] + (parts[1][^2] == 'A' ? "B" : "A") + parts[1][^1];

        Assert.Null(new SessionTicketService(new EphemeralTicketKey(), _time).Validate(ticket, PortalSession));
        Assert.Null(service.Validate($"{parts[0]}.{forgedPayload}.{parts[2]}", PortalSession));
        Assert.Null(service.Validate(ticket, "a-different-portal-session"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("t1.")]
    [InlineData("t1.e30.AAAA")]
    [InlineData("not-a-ticket")]
    [InlineData("t1.!!!.???")]
    public void Garbage_is_rejected_without_throwing(string? ticket)
    {
        Assert.Null(new SessionTicketService(_key, _time).Validate(ticket, PortalSession));
    }
}

public class DirectoryTextTests
{
    [Theory]
    [InlineData("josh", "josh")]
    [InlineData("  LOCAL\\josh ", "josh")]
    [InlineData("josh@example.com", "josh@example.com")]
    [InlineData("", null)]
    [InlineData("LOCAL\\", null)]
    [InlineData("a\\b\\c", null)]
    [InlineData("tab\tname", null)]
    public void Login_names_are_normalized(string input, string? expected)
    {
        Assert.Equal(expected, LoginName.Normalize(input));
    }

    [Fact]
    public void Filter_values_are_escaped()
    {
        Assert.Equal(@"a\2a\28b\29\5c\00", LdapFilter.Escape("a*(b)\\\0"));
    }

    [Theory]
    [InlineData("CN=Domain Users,CN=Users,DC=example,DC=test", "Domain Users")]
    [InlineData(@"CN=Smith\, Ann,OU=Staff,DC=example,DC=test", "Smith, Ann")]
    [InlineData(@"CN=Jos\C3\A9 Garc\C3\ADa,OU=Staff,DC=example,DC=test", "José García")]
    [InlineData("no-equals-sign", "no-equals-sign")]
    public void The_first_rdn_value_is_unescaped(string dn, string expected)
    {
        Assert.Equal(expected, DistinguishedNames.FirstValue(dn));
    }

    [Fact]
    public void Photos_become_data_urls_unless_too_large()
    {
        Assert.StartsWith("data:image/jpeg;base64,", PhotoData.ToDataUrl([0xFF, 0xD8, 0xFF]), StringComparison.Ordinal);
        Assert.StartsWith("data:image/png;base64,", PhotoData.ToDataUrl([0x89, 0x50, 0x4E, 0x47, 0x0D]), StringComparison.Ordinal);
        Assert.Null(PhotoData.ToDataUrl(new byte[PhotoData.MaxBytes + 1]));
        Assert.Null(PhotoData.ToDataUrl([]));
    }
}
