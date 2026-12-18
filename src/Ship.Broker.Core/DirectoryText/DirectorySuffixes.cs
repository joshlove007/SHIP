using Microsoft.Extensions.Options;
using Ship.Broker.Core.Registration;

namespace Ship.Broker.Core.DirectoryText;

/// <summary>The suffixes the directory treats as its own when names are looked up (see <see cref="LoginName.LookupKey"/>).</summary>
public static class DirectorySuffixes
{
    /// <summary>
    /// The AD DNS domain, the forest's alternate UPN suffixes and the registration suffix, without blanks or repeats. The
    /// registration suffix only counts while registration is available: sign-in, password changes and recovery look names up
    /// through this list, so a Registration section that's off, half set up or refused must never stop them.
    /// </summary>
    public static string[] Known(string? dnsDomain, IOptionsMonitor<RegistrationPolicy> registration, IEnumerable<string> forest)
    {
        ArgumentNullException.ThrowIfNull(registration);
        ArgumentNullException.ThrowIfNull(forest);
        var registrationSuffix = registration.CurrentOrNull() is { IsAvailable: true } open ? open.NormalizedUpnSuffix : null;
        return [.. new[] { dnsDomain, registrationSuffix }.Concat(forest)
            .Where(suffix => !string.IsNullOrWhiteSpace(suffix)).Select(suffix => suffix!).Distinct(StringComparer.OrdinalIgnoreCase)];
    }
}
