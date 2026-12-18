using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace Ship.Broker.Core.Questions;

/// <summary>
/// Reads the response sets PWM stores (through ldapchai's <c>ChaiResponseSet</c>), for example in <c>pwmResponseSet</c>:
/// a config object record <c>0002#.#.#</c> (record type, two empty GUIDs) followed by XML like
/// <c>&lt;ResponseSet caseInsensitive="true" minRandomRequired="2" ...&gt;&lt;response adminDefined="true" required="false"
/// minLength="4" maxLength="200"&gt;&lt;challenge&gt;...&lt;/challenge&gt;&lt;answer format="PBKDF2_SHA512" hashcount="500000"
/// salt="..."&gt;...&lt;/answer&gt;&lt;/response&gt;...&lt;/ResponseSet&gt;</c>. SHIP never writes this format.
/// </summary>
/// <remarks>
/// Helpdesk responses are skipped, and PWM's required and minimum-random settings are replaced by SHIP's own recovery
/// rules (<see cref="SecurityQuestionsPolicy.QuestionsToAsk"/> and the recovery profile).
/// </remarks>
public static partial class PwmResponseSet
{
    /// <summary>ldapchai's record type for response sets (<c>CR_CHAI_STORAGE_RECORD_ID</c>).</summary>
    public const string RecordType = "0002";

    private const int MaxLength = 256 * 1024;

    public static StoredResponseSet? Parse(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length > MaxLength)
        {
            return null;
        }

        var xml = value.TrimStart();
        // ConfigObjectRecord: TYPE#GUID1#GUID2#PAYLOAD, with "." for an empty GUID.
        if (Record().Match(xml) is { Success: true } record)
        {
            if (record.Groups["type"].Value != RecordType)
            {
                return null;
            }

            xml = record.Groups["payload"].Value;
        }

        if (!xml.StartsWith('<'))
        {
            return null;
        }

        XElement root;
        try
        {
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxLength };
            using var reader = XmlReader.Create(new StringReader(xml), settings);
            root = XDocument.Load(reader).Root!;
        }
        catch (XmlException)
        {
            return null;
        }

        if (root.Name.LocalName != "ResponseSet")
        {
            return null;
        }

        var caseInsensitive = bool.TryParse((string?)root.Attribute("caseInsensitive"), out var ci) && ci;
        var responses = new List<StoredResponse>();
        foreach (var response in root.Elements("response"))
        {
            var question = response.Element("challenge")?.Value;
            if (string.IsNullOrWhiteSpace(question) || response.Element("answer") is not { } answer)
            {
                continue;
            }

            responses.Add(new StoredResponse(
                question.Trim(),
                bool.TryParse((string?)response.Attribute("adminDefined"), out var adminDefined) && adminDefined,
                PwmAnswer.FromXml(answer, caseInsensitive)));
        }

        return responses.Count == 0 ? null : new StoredResponseSet(ResponseFormat.Pwm, responses, ParseTime((string?)root.Attribute("time")));
    }

    // ldapchai writes "yyyy-MM-dd HH:mm:ss Z" in UTC, for example "2024-03-01 18:22:05 +0000".
    private static DateTimeOffset? ParseTime(string? value) =>
        DateTimeOffset.TryParseExact(value, "yyyy-MM-dd HH:mm:ss zzz", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time) ||
        DateTimeOffset.TryParseExact(value?.Insert(Math.Max(0, value.Length - 2), ":"), "yyyy-MM-dd HH:mm:ss zzz", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out time)
            ? time.ToUniversalTime()
            : null;

    [GeneratedRegex(@"\A(?<type>[^#<]+)#(?<guid1>[^#<]*)#(?<guid2>[^#<]*)#(?<payload>.*)\z", RegexOptions.Singleline | RegexOptions.CultureInvariant)]
    private static partial Regex Record();
}
