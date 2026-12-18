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
}
