using Ship.Portal.Components.Common;

namespace Ship.Tests;

/// <summary>What screen readers hear after a search.</summary>
public class ShipTextFoundTests
{
    [Theory]
    [InlineData(0, "person", "No people found.")]
    [InlineData(1, "person", "1 person found.")]
    [InlineData(3, "person", "3 people found.")]
    [InlineData(0, "user", "No users found.")]
    [InlineData(2, "user", "2 users found.")]
    public void The_count_reads_as_English(int count, string unit, string expected) =>
        Assert.Equal(expected, ShipText.Found(count, more: false, unit));
}
