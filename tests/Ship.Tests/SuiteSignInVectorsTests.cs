using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Ship.Broker.Core.DirectoryText;

namespace Ship.Tests;

/// <summary>
/// The Suite sign-in profile's vectors that SHIP's own code implements: LDAP filter and DN escaping, and objectGUID as text.
/// Other apps consume the same file, so it has to agree with SHIP. The PKCE vector is RFC 7636's, checked here so a typo in
/// the file can't spread. The profile lives in OwnWaters (pinned under TestData/OwnWaters); SHIP keeps its old copy in
/// docs/suite until HomePort has moved, so both are checked.
/// </summary>
public sealed class SuiteSignInVectorsTests
{
    private const string OldCopy = "docs/suite/";
    private const string Pinned = "tests/Ship.Tests/TestData/OwnWaters/";

    private static readonly Lazy<IReadOnlyList<JsonElement>> Files = new(() =>
        [.. new[] { OldCopy, Pinned }.Select(folder => JsonElement.Parse(File.ReadAllText(InRepository(folder + "sign-in-vectors.json"))))]);

    private static string InRepository(string path)
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(directory!.FullName, "Ship.slnx")))
        {
            directory = directory.Parent;
        }

        return Path.Combine(directory.FullName, path);
    }

    // HomePort still reads SHIP's copy, so it mustn't drift from the one OwnWaters keeps.
    [Fact]
    public void The_old_vectors_are_byte_for_byte_OwnWaters() =>
        Assert.Equal(File.ReadAllBytes(InRepository(Pinned + "sign-in-vectors.json")), File.ReadAllBytes(InRepository(OldCopy + "sign-in-vectors.json")));

    [Fact]
    public void The_old_profile_is_OwnWaters_plus_the_moved_note()
    {
        // Line endings aside: a checkout may rewrite a text file's.
        var lines = File.ReadAllText(InRepository(OldCopy + "sign-in-profile.md")).ReplaceLineEndings("\n").Split('\n').ToList();
        var note = lines.FindIndex(line => line.StartsWith("> **Moved.**", StringComparison.Ordinal));
        Assert.True(note >= 0, "The old profile has to say it moved.");
        var length = lines.Skip(note).TakeWhile(line => line.StartsWith('>')).Count();
        // The note and the blank line after it.
        lines.RemoveRange(note, length + 1);

        Assert.Equal(File.ReadAllText(InRepository(Pinned + "sign-in-profile.md")).ReplaceLineEndings("\n"), string.Join('\n', lines));
    }

    private static IEnumerable<JsonElement> Cases(string section) =>
        Files.Value.SelectMany(file => file.GetProperty(section).EnumerateArray());

    [Fact]
    public void Ldap_filter_escaping_matches_the_vectors()
    {
        foreach (var item in Cases("ldapFilterEscape"))
        {
            Assert.Equal(item.GetProperty("output").GetString(), LdapFilter.Escape(item.GetProperty("input").GetString()!));
        }
    }

    [Fact]
    public void Dn_value_escaping_matches_the_vectors()
    {
        foreach (var item in Cases("ldapDnEscape"))
        {
            Assert.Equal(item.GetProperty("output").GetString(), RelativeDistinguishedName.EscapeValue(item.GetProperty("input").GetString()!));
        }
    }

    [Fact]
    public void Object_guids_are_written_in_windows_byte_order()
    {
        foreach (var item in Cases("objectGuid"))
        {
            Assert.Equal(item.GetProperty("text").GetString(), new Guid(Convert.FromHexString(item.GetProperty("bytes").GetString()!)).ToString("D"));
        }
    }

    [Fact]
    public void Pkce_vector_is_rfc_7636s()
    {
        foreach (var item in Cases("pkce"))
        {
            var hash = SHA256.HashData(Encoding.ASCII.GetBytes(item.GetProperty("verifier").GetString()!));
            Assert.Equal(item.GetProperty("challenge").GetString(), Convert.ToBase64String(hash).TrimEnd('=').Replace('+', '-').Replace('/', '_'));
        }
    }
}
