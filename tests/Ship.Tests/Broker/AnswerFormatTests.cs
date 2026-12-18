using System.Xml.Linq;
using Ship.Broker.Core.Questions;

namespace Ship.Tests.Broker;

/// <summary>
/// Stored answer formats. The PWM vectors were computed with a small Python replica of ldapchai's answer hashing
/// (PBKDF2Answer and HashSaltAnswer: Java trim and toLowerCase, salt text as UTF-8, PBKDF2 output 64/128/192 bytes,
/// digests repeated hashcount times for version B), not taken from anyone's real answers.
/// </summary>
public class AnswerFormatTests
{
    private const string Salt = "Qx7GmT2pVbN9cLs4WkZ1hY8rJd3FeA6u";

    private static readonly IAnswerPepper Pepper = new FixedPepper(1);

    [Theory]
    [InlineData("PBKDF2_SHA512", 1000, true, "1EDSGEBMEd8LVp7Wa8UDBkFeXmdmCnXOmjfx7D6UkkXqxnho29BfkCsKdmB+xDO91mhESsvI+OJCnYnOvc+OyavOZvFCZU1n9o3OwWPYaQxq77xJxBPBPOuBHIHeS2Eh0yCZmOplNiWJBqH9+YfatrbjtlJFlqM6/ofmHXBTppLw5W7LBdpjZdQxwVzDhF+rHXtc2jjmuQ3rJFjTZOK3NRYB/SNjkW0GWf6q6ysRkHj3gUIV3wzDRhPS5Kvg4SG0", "  ELM street ", "Elm St")]
    [InlineData("PBKDF2_SHA256", 1000, true, "afUEnBTlYhsgZRG68rq+WrAwuELxG0wCsK5W/bTXTfrrKm31oJ/Zw1xdmJNQ8vTTrV0byGrGMQEjQ14anQThZ2gZosmAl4jeUITCE/xOd/ATDxs6KYHsXp2zZT8LXH2E/jW9H8guzcYSuKqy8MhZASy6sHhF5ofLQzp3jYLoH7g=", "REX", "Rex!")]
    [InlineData("PBKDF2", 1000, false, "V3OJvkXucjN1PsgYUjHiV6u2Eu3I813+4hWgyiU9Ao+WLu+Do0CmWdbzfgEvznmd1EqqjdMWGSahDdyD4mBkLw==", "Springfield\t", "springfield")]
    public void Pbkdf2_answers_from_PWM_are_checked_like_ldapchai(string format, int hashCount, bool caseInsensitive, string hash, string right, string wrong)
    {
        var answer = Answer($"<answer format=\"{format}\" hashcount=\"{hashCount}\" salt=\"{Salt}\">{hash}</answer>", caseInsensitive);

        Assert.True(answer.IsSupported);
        Assert.True(answer.Matches(right, Pepper));
        Assert.False(answer.Matches(wrong, Pepper));
    }

    [Theory]
    [InlineData("SHA1_SALT", 3, Salt, "B:4lqO9rymTx70qx2WtvC3bGEOrQM=")]
    [InlineData("SHA256_SALT", 5, Salt, "pbCiPKWnasiBo9Jd+azbGV8fnRgmTk3KIfj2p3mNe5Q=")]
    [InlineData("SHA512_SALT", 2, Salt, "B:h4RbvjveR/lXQ99d7Z9Uj39EvtvZcZ4NQyG86JNsdKZ+gkc+ukflmvsf2bcHWKX1vs+ctApYvYaWWBx4+1o39A==")]
    [InlineData("MD5", 1, "", "B:SNYhWQPf9WI45S6IkTgMjw==")]
    [InlineData("SHA1", 1, "", "TJqCznLKJRnzjQrwq7tM7Ln87Kk=")]
    public void Older_digest_answers_from_PWM_are_checked_too(string format, int hashCount, string salt, string hash)
    {
        var saltAttribute = salt.Length > 0 ? $" salt=\"{salt}\"" : string.Empty;
        var answer = Answer($"<answer format=\"{format}\" hashcount=\"{hashCount}\"{saltAttribute}>{hash}</answer>", caseInsensitive: true);

        Assert.True(answer.Matches(" Blue ", Pepper));
        Assert.False(answer.Matches("Bleu", Pepper));
    }

    [Fact]
    public void PWM_default_strength_is_500000_iterations_of_PBKDF2_SHA512()
    {
        var answer = Answer(
            $"<answer format=\"PBKDF2_SHA512\" hashcount=\"500000\" salt=\"{Salt}\">eVW1E7UgRWZuQ4NBFwrdqozPSriYFdiVfBXfQiD8rl2Sv6zMQSByJLKdgPXIPHEziL5IjTlHd9v06xdLQnwTGXh5nqd/UK6YwOhrcB+VaVF7M7h0T+EvU+YA4FBJVULZHU9rBt32mzwDp5yLArI4WimtqRTtNdPNsQ+oDyFDLlJejDcyhCacIDMR5k51of80l9m2FyMpqCefV6toIfQjQtI++dgGJX3pMVK4OXMQ3f2KiHd0jkGipJodP06YX5If</answer>",
            caseInsensitive: true);

        Assert.True(answer.Matches("Elm Street", Pepper));
    }

    [Fact]
    public void Lower_case_follows_Java_including_the_final_sigma()
    {
        var answer = Answer(
            $"<answer format=\"PBKDF2_SHA512\" hashcount=\"1000\" salt=\"{Salt}\">t3A3DFX9916x0bHQ8bVT2nuQubAcOuhOi0zEV+LjFZ3uz9/elZ/V84XgbC7tJ/DAjWBiXQLGU94TIwZ544YEMbx+rbPPUZ6wp6bK3fLEl+ZvCT3v/jgzntK5mzZMFw3ZfHq9UDtOTewwQk2YfsUxiZiGUCQpN7MNoPePquwhlUi4jO+naXGZ9IRiWv+ljYCaQAU26dRaZHHdozuhm+rZX+rYdwx40wB4VZY0bcpkZvkbExz89tWQOVCuaGfUAcK5</answer>",
            caseInsensitive: true);

        Assert.Equal("οδος αθηνας", AnswerText.NormalizeLikePwm("ΟΔΟΣ ΑΘΗΝΑΣ", caseInsensitive: true));
        Assert.True(answer.Matches("ΟΔΟΣ ΑΘΗΝΑΣ", Pepper));
    }

    [Fact]
    public void Text_answers_compare_ignoring_case_and_unknown_formats_never_match()
    {
        Assert.True(Answer("<answer format=\"TEXT\">Blue</answer>", true).Matches(" blue", Pepper));
        Assert.True(Answer("<answer>Blue</answer>", true).Matches("BLUE", Pepper));
        Assert.False(Answer("<answer format=\"TEXT\">Blue</answer>", false).Matches("blue", Pepper));

        var bcrypt = Answer("<answer format=\"BCRYPT\">$2a$10$abcdefghijklmnopqrstuuJ0xVf1aN8bR0Hc3cOpSq1qXnD3z0Ffe</answer>", true);
        Assert.False(bcrypt.IsSupported);
        Assert.False(bcrypt.Matches("anything", Pepper));
    }

    [Fact]
    public void A_whole_pwmResponseSet_value_is_read_with_its_questions()
    {
        var value =
            "0002#.#.#<?xml version=\"1.0\" encoding=\"UTF-8\"?><ResponseSet caseInsensitive=\"true\" chaiVersion=\"0.8.7\" challengeSetID=\"PWM-defined v2.0.8\" " +
            "locale=\"en\" minRandomRequired=\"2\" time=\"2024-03-01 18:22:05 +0000\" version=\"2\">" +
            "<response adminDefined=\"true\" maxLength=\"200\" minLength=\"4\" required=\"false\"><challenge>What street did you grow up on?</challenge>" +
            $"<answer format=\"SHA1_SALT\" hashcount=\"3\" salt=\"{Salt}\">B:4lqO9rymTx70qx2WtvC3bGEOrQM=</answer></response>" +
            "<response adminDefined=\"false\" maxLength=\"200\" minLength=\"4\" required=\"false\"><challenge>Favourite band?</challenge>" +
            "<answer format=\"SCRYPT\">$s0$e0801$c2FsdA==$aGFzaA==</answer></response>" +
            "<helpdesk-response adminDefined=\"true\" required=\"false\"><challenge>Helpdesk only</challenge><answer format=\"TEXT\">x</answer></helpdesk-response>" +
            "</ResponseSet>";

        var set = StoredResponseSet.Parse(value)!;

        Assert.Equal(ResponseFormat.Pwm, set.Format);
        Assert.Equal(["What street did you grow up on?", "Favourite band?"], set.Responses.Select(response => response.Question));
        Assert.True(set.Responses[0].AdminDefined);
        Assert.Equal(new DateTimeOffset(2024, 3, 1, 18, 22, 5, TimeSpan.Zero), set.SetAt);
        Assert.Single(set.Usable);
        Assert.True(set.Usable[0].Answer.Matches("BLUE", Pepper));
    }

    [Theory]
    [InlineData("0002#.#.#<ResponseSet><response><challenge>Q</challenge>")]
    [InlineData("0003#.#.#<ResponseSet caseInsensitive=\"true\"><response><challenge>Q</challenge><answer>x</answer></response></ResponseSet>")]
    [InlineData("0002#.#.#<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///c:/windows/win.ini\">]><ResponseSet><response><challenge>&x;</challenge><answer>x</answer></response></ResponseSet>")]
    [InlineData("not a response set")]
    [InlineData("ship1#{not json")]
    public void Damaged_or_hostile_values_are_not_read(string value) => Assert.Null(StoredResponseSet.Parse(value));

    [Fact]
    public void SHIP_answers_are_peppered_slow_hashes_that_ignore_spacing_and_case()
    {
        var value = ShipResponseSet.Create([("What street did you grow up on?", true, "Elm  Street")], caseInsensitive: true, DateTimeOffset.UnixEpoch, Pepper, 1000);

        Assert.StartsWith("ship1#", value, StringComparison.Ordinal);
        Assert.Contains("What street did you grow up on?", value, StringComparison.Ordinal);
        Assert.DoesNotContain("Elm", value, StringComparison.OrdinalIgnoreCase);
        var answer = StoredResponseSet.Parse(value)!.Usable.Single().Answer;
        Assert.True(answer.Matches("  elm street", Pepper));
        Assert.True(answer.Matches("ＥＬＭ STREET", Pepper));
        Assert.False(answer.Matches("elm streets", Pepper));
        Assert.False(answer.Matches("elm street", new FixedPepper(2)));
    }

    [Fact]
    public void The_same_answer_hashes_differently_every_time()
    {
        var first = ShipResponseSet.Create([("Q one", true, "same answer")], true, DateTimeOffset.UnixEpoch, Pepper, 1000);
        var second = ShipResponseSet.Create([("Q one", true, "same answer")], true, DateTimeOffset.UnixEpoch, Pepper, 1000);

        Assert.NotEqual(first, second);
    }

    [Theory]
    [InlineData("  Elm \t Street\u00A0", true, "elm street")]
    [InlineData("Elm Street", false, "Elm Street")]
    [InlineData("ﬁsh", true, "fish")]
    public void SHIP_normalizes_answers_before_hashing(string typed, bool caseInsensitive, string expected) =>
        Assert.Equal(expected, AnswerText.Normalize(typed, caseInsensitive));

    private static PwmAnswer Answer(string xml, bool caseInsensitive) => PwmAnswer.FromXml(XElement.Parse(xml), caseInsensitive);
}
