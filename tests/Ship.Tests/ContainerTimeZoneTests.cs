using Ship.Portal.Hosting;

namespace Ship.Tests.Hosting;

public class ContainerTimeZoneTests
{
    [Theory]
    [InlineData(null, null)]
    [InlineData("UTC", null)]
    [InlineData(":UTC", null)]
    // What the chiseled image did before it carried the zone files: TZ named a zone it didn't have.
    [InlineData("Not/A_Zone", "Not/A_Zone")]
    [InlineData(":Not/A_Zone", ":Not/A_Zone")]
    public void A_TZ_the_container_has_no_zone_for_is_reported(string? tz, string? expected) =>
        Assert.Equal(expected, ContainerTimeZone.Unknown(tz));
}
