using System.Security.Cryptography;
using Ship.Channel;

namespace Ship.Core.Passwords;

/// <summary>Random passwords for admin resets that meet the domain's length and complexity rules.</summary>
public static class PasswordGenerator
{
    public const int DefaultLength = 16;

    // Look-alikes (I, l, 1, O, 0) are left out so a password read over the phone survives.
    private const string Upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const string Lower = "abcdefghijkmnopqrstuvwxyz";
    private const string Digits = "23456789";
    private const string Symbols = "!@#$%^&*-_=+?";
    private const string All = Upper + Lower + Digits + Symbols;

    public static string Generate(PasswordPolicy policy, string? samAccountName = null, string? displayName = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var length = Math.Max(DefaultLength, policy.MinimumLength);
        string password;
        var attempts = 0;
        do
        {
            var chars = new char[length];
            chars[0] = RandomNumberGenerator.GetItems<char>(Upper, 1)[0];
            chars[1] = RandomNumberGenerator.GetItems<char>(Lower, 1)[0];
            chars[2] = RandomNumberGenerator.GetItems<char>(Digits, 1)[0];
            chars[3] = RandomNumberGenerator.GetItems<char>(Symbols, 1)[0];
            RandomNumberGenerator.GetItems<char>(All, length - 4).CopyTo(chars, 4);
            RandomNumberGenerator.Shuffle(chars.AsSpan());
            password = new string(chars);
        }
        while (!PasswordRules.AllMet(PasswordRules.Evaluate(policy, password, samAccountName, displayName)) && ++attempts < 100);

        return password;
    }
}
