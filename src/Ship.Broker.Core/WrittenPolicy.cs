using Microsoft.Extensions.Configuration;
using Ship.Broker.Core.Authenticator;

namespace Ship.Broker.Core;

/// <summary>
/// policy.json as written, for the few decisions that can't wait for a section to be fixed when it can't be used (it breaks
/// its rules, the file has a section the broker doesn't know, or the file couldn't be read at all). Only ever used to be
/// more careful: what's written can rule something out, never let more through than the section would.
/// </summary>
public sealed class WrittenPolicy(IConfiguration policy)
{
    /// <summary>No good version of the file has been read, so nothing is known about what it says.</summary>
    public bool IsUnreadable => policy[BrokerPolicy.UnreadableKey] is not null;

    /// <summary>A setting's text as written, or null when it isn't there (or the file couldn't be read).</summary>
    public string? Value(string section, string setting) => IsUnreadable ? null : policy.GetSection(section)[setting];

    /// <summary>
    /// True when the Authenticator section as written can't have asked for codes at sign-in: it isn't there, it leaves
    /// authenticator apps off (<c>Enabled</c> missing or false), or it says <c>SignIn</c> <c>Off</c>. False when it might
    /// have, when it isn't an object, or when the file couldn't be read.
    /// </summary>
    public bool RulesOutSignInCodes
    {
        get
        {
            if (IsUnreadable)
            {
                return false;
            }

            var section = policy.GetSection(AuthenticatorPolicy.SectionName);
            var named = policy.GetChildren().Any(child => child.Key.Equals(AuthenticatorPolicy.SectionName, StringComparison.OrdinalIgnoreCase));
            if ((!section.Exists() && !named) || section.Value == BrokerPolicy.EmptyObject)
            {
                return true;
            }

            if (!section.GetChildren().Any())
            {
                // Not an object: there's no telling what was meant.
                return false;
            }

            var enabled = section[nameof(AuthenticatorPolicy.Enabled)];
            if (enabled is null || (bool.TryParse(enabled.Trim(), out var on) && !on))
            {
                return true;
            }

            return string.Equals(section[nameof(AuthenticatorPolicy.SignIn)]?.Trim(), nameof(AuthenticatorSignIn.Off), StringComparison.OrdinalIgnoreCase);
        }
    }
}
