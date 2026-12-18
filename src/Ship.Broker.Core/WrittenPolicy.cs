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

    /// <summary>
    /// A setting as written: <see cref="WrittenSetting.Text"/> holds its text when it's a plain value, and
    /// <see cref="WrittenSetting.Malformed"/> is true when it's there but isn't (null, an object or a list, or its section
    /// isn't an object), or when the file couldn't be read, so there's no telling what it says. Neither: it isn't there.
    /// </summary>
    public WrittenSetting Setting(string section, string setting)
    {
        if (IsUnreadable)
        {
            return WrittenSetting.Unknown;
        }

        var named = policy.GetChildren().FirstOrDefault(child => child.Key.Equals(section, StringComparison.OrdinalIgnoreCase));
        if (named is null || named.Value == BrokerPolicy.EmptyObject)
        {
            return WrittenSetting.Missing;
        }

        var children = named.GetChildren().ToList();
        if (children.Count == 0)
        {
            // The section itself is null, text or a list.
            return WrittenSetting.Unknown;
        }

        var child = children.FirstOrDefault(entry => entry.Key.Equals(setting, StringComparison.OrdinalIgnoreCase));
        if (child is null)
        {
            return WrittenSetting.Missing;
        }

        return child.Value is { } text and not BrokerPolicy.EmptyList and not BrokerPolicy.EmptyObject && !child.GetChildren().Any()
            ? new WrittenSetting(text, false)
            : WrittenSetting.Unknown;
    }

    /// <summary>
    /// True when the Authenticator section as written can't have asked for codes at sign-in: it isn't there, it leaves
    /// authenticator apps off (<c>Enabled</c> missing or false), or it says <c>SignIn</c> <c>Off</c>. False when it might
    /// have: when it isn't an object, when <c>Enabled</c> or <c>SignIn</c> is there but isn't a plain value (null, an
    /// object or a list; there's no telling what was meant), or when the file couldn't be read.
    /// </summary>
    public bool RulesOutSignInCodes
    {
        get
        {
            if (IsUnreadable)
            {
                return false;
            }

            var named = policy.GetChildren().Any(child => child.Key.Equals(AuthenticatorPolicy.SectionName, StringComparison.OrdinalIgnoreCase));
            if (!named)
            {
                return true;
            }

            var enabled = Setting(AuthenticatorPolicy.SectionName, nameof(AuthenticatorPolicy.Enabled));
            var signIn = Setting(AuthenticatorPolicy.SectionName, nameof(AuthenticatorPolicy.SignIn));
            if (enabled.Malformed || signIn.Malformed)
            {
                return false;
            }

            if (enabled.Text is null || (bool.TryParse(enabled.Text.Trim(), out var on) && !on))
            {
                return true;
            }

            return string.Equals(signIn.Text?.Trim(), nameof(AuthenticatorSignIn.Off), StringComparison.OrdinalIgnoreCase);
        }
    }
}

/// <summary>A setting as written in policy.json (see <see cref="WrittenPolicy.Setting"/>).</summary>
public readonly record struct WrittenSetting(string? Text, bool Malformed)
{
    public static WrittenSetting Missing => new(null, false);

    public static WrittenSetting Unknown => new(null, true);
}
