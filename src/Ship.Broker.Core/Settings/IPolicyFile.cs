using Microsoft.Extensions.Primitives;

namespace Ship.Broker.Core.Settings;

/// <summary>Where the broker policy is kept: <c>policy.json</c> on a DC, memory in tests and the dev harness.</summary>
public interface IPolicyFile
{
    /// <summary>The file's text, or null when there is no file (then every setting keeps its default).</summary>
    string? Read();

    /// <summary>Replaces the whole file in one step, keeping its locked-down permissions.</summary>
    void Write(string text);

    /// <summary>Fires when the file may have changed, for example because an admin edited it by hand.</summary>
    IChangeToken Watch();
}
