using System.Net;
using Microsoft.AspNetCore.Http;
using Ship.Portal.Auth;

namespace Ship.Tests.Auth;

public class ClientAddressTests
{
    [Fact]
    public void The_address_seen_when_the_circuit_connected_is_kept_after_the_request_is_gone()
    {
        var accessor = new HttpContextAccessor { HttpContext = new DefaultHttpContext() };
        accessor.HttpContext.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.10");
        var address = new ClientAddress(accessor);

        address.Capture();
        accessor.HttpContext = null;

        Assert.Equal("192.0.2.10", address.Value);
    }

    [Theory]
    [InlineData("::ffff:192.0.2.10", null, "192.0.2.10")]
    [InlineData("2001:db8::5", null, "2001:db8::5")]
    [InlineData("192.0.2.10", "198.51.100.7", null)]
    [InlineData(null, null, null)]
    public void The_address_for_admin_checks_is_only_one_SHIP_is_sure_of(string? remote, string? leftOverForwardedFor, string? expected)
    {
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = remote is null ? null : IPAddress.Parse(remote);
        if (leftOverForwardedFor is not null)
        {
            // The forwarded headers middleware leaves X-Forwarded-For when it didn't trust (or didn't read) every hop.
            context.Request.Headers["X-Forwarded-For"] = leftOverForwardedFor;
        }

        var address = new ClientAddress(new HttpContextAccessor { HttpContext = context });

        Assert.Equal(expected, address.Verified);
    }
}
