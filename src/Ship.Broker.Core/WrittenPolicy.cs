using Microsoft.Extensions.Configuration;
using Ship.Broker.Core.Authenticator;

namespace Ship.Broker.Core;

/// <summary>
/// policy.json as written, for the few decisions that can't wait for a section to be fixed when it can't be used (it breaks
/// its rules, the file has a section the broker doesn't know, or the file couldn't be read at all). Only ever used to be
/// more careful: what's written can rule something out, never let more through than the section would. The one other use
/// is <see cref="Mail.PortalAddress"/>, which reads the portal's address on its own (checked by its own rules) so links in
/// emails don't depend on unrelated settings next to it.
/// </summary>
public sealed class WrittenPolicy(IConfiguration policy)
{
    /// <summary>No good version of the file has been read, so nothing is known about what it says.</summary>
    public bool IsUnreadable => policy[BrokerPolicy.UnreadableKey] is not null;

    /// <summary>How a section is written: not there, an object, or anything else (unknown).</summary>
    public enum SectionShape
    {
        Missing,
        Readable,
        Malformed,
    }

    /// <summary>
    /// The one way every read here looks at a section: <see cref="SectionShape.Readable"/> (with <paramref name="section"/>
    /// set) only for a JSON object whose names aren't numbers; anything else that's written (null, text, a number, an
    /// empty or non-empty list, which the configuration shows as numbered children) is <see cref="SectionShape.Malformed"/>,
    /// as is a file that couldn't be read.
    /// </summary>
    public SectionShape TryReadSectionObject(string name, out IConfigurationSection? section)
    {
        section = null;
        if (IsUnreadable)
        {
            return SectionShape.Malformed;
        }

        var named = policy.GetChildren().FirstOrDefault(child => child.Key.Equals(name, StringComparison.OrdinalIgnoreCase));
        if (named is null)
        {
            return SectionShape.Missing;
        }

        if (named.Value == BrokerPolicy.EmptyObject)
        {
            section = named;
            return SectionShape.Readable;
        }

        var children = named.GetChildren().ToList();
        // A plain value or JSON null (no children), or a list (children named 0, 1, ...): no setting can be read from it.
        if (named.Value is not null || children.Count == 0 || children.Any(child => child.Key.Length > 0 && child.Key.All(char.IsAsciiDigit)))
        {
            return SectionShape.Malformed;
        }

        section = named;
        return SectionShape.Readable;
    }

    /// <summary>
    /// A setting as written: <see cref="WrittenSetting.Text"/> holds its text when it's a plain value, and
    /// <see cref="WrittenSetting.Malformed"/> is true when it's there but isn't (null, an object or a list), when its
    /// section isn't an object (<see cref="TryReadSectionObject"/>), or when the file couldn't be read, so there's no
    /// telling what it says. Neither: it isn't there.
    /// </summary>
    public WrittenSetting Setting(string section, string setting)
    {
        switch (TryReadSectionObject(section, out var named))
        {
            case SectionShape.Missing:
                return WrittenSetting.Missing;
            case SectionShape.Malformed:
                return WrittenSetting.Unknown;
        }

        var child = named!.GetChildren().FirstOrDefault(entry => entry.Key.Equals(setting, StringComparison.OrdinalIgnoreCase));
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
    /// have: when it isn't an object (<see cref="TryReadSectionObject"/>), when <c>Enabled</c> or <c>SignIn</c> is there
    /// but isn't a plain value (null, an object or a list; there's no telling what was meant), or when the file couldn't
    /// be read.
    /// </summary>
    public bool RulesOutSignInCodes
    {
        get
        {
            switch (TryReadSectionObject(AuthenticatorPolicy.SectionName, out _))
            {
                case SectionShape.Missing:
                    return true;
                case SectionShape.Malformed:
                    return false;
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
