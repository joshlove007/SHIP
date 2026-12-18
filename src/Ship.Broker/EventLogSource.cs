using System.Security;
using Microsoft.Win32;

namespace Ship.Broker;

internal static class EventLogSource
{
    public const string Name = "SHIP Broker";

    /// <summary>
    /// Points the "SHIP Broker" event source at a message file so Event Viewer shows the text. .NET would register its own
    /// EventLogMessages.dll, but a single-file app has no such file on disk, so use the copy every Windows installation has
    /// in the .NET Framework folder. Needs to run elevated; without that, events are still written, just harder to read.
    /// </summary>
    public static void EnsureRegistered()
    {
        var messageFile = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Microsoft.NET", "Framework64", "v4.0.30319", "EventLogMessages.dll");
        if (!File.Exists(messageFile))
        {
            return;
        }

        try
        {
            using var key = Registry.LocalMachine.CreateSubKey($@"SYSTEM\CurrentControlSet\Services\EventLog\Application\{Name}");
            if (!string.Equals(key.GetValue("EventMessageFile") as string, messageFile, StringComparison.OrdinalIgnoreCase))
            {
                key.SetValue("EventMessageFile", messageFile, RegistryValueKind.ExpandString);
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            // Not elevated (for example `ship-broker --help` from a normal prompt). Nothing to do.
        }
    }
}
