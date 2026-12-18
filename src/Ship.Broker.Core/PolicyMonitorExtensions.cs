using Microsoft.Extensions.Options;

namespace Ship.Broker.Core;

/// <summary>Reading another feature's policy section without depending on it being usable.</summary>
public static class PolicyMonitorExtensions
{
    /// <summary>
    /// The section as it applies now, or null when it's refused (<see cref="BrokerPolicy.FileName"/> can't be read, or the
    /// section can't be read or breaks its rules; events 3006 and 8007 already say so). For code that only uses another
    /// feature's settings as an extra, such as sign-in looking at the registration suffix, and must keep working without them.
    /// </summary>
    public static T? CurrentOrNull<T>(this IOptionsMonitor<T> monitor)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(monitor);
        try
        {
            return monitor.CurrentValue;
        }
        catch (Exception ex) when (ex is InvalidOperationException or FormatException)
        {
            return null;
        }
    }
}
