using System.Net;
using Ship.Portal.Hosting;

namespace Ship.Tests.Hosting;

public class ListenAddressTests
{
    [Fact]
    public void Outside_a_container_the_portal_only_listens_on_loopback()
    {
        // Development and test runs must never open the machine to the network (or trigger firewall prompts).
        Assert.NotEqual("true", Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER"));
        Assert.Equal(IPAddress.Loopback, new PortalHostingOptions().GetListenAddress());
    }

    [Fact]
    public void An_explicit_listen_address_wins()
    {
        Assert.Equal(IPAddress.Any, new PortalHostingOptions { ListenAddress = "0.0.0.0" }.GetListenAddress());
    }
}