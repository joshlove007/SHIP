using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>An object's attributes as read for the editor: what its classes allow, what the admin may write, and the values.</summary>
public sealed record AdminSheetSource(
    AdminObjectSummary Summary,
    AdminEntry Head,
    AdminEntry Values,
    DirectorySchema Schema,
    IReadOnlySet<string> Allowed,
    IReadOnlySet<string> Required,
    IReadOnlySet<string> Effective,
    bool IsCritical);

/// <summary>
/// The "All attributes" view: lists every attribute an object's classes allow (from the schema, plus allowedAttributes),
/// decodes values by syntax, works out what the admin may change, and turns edits into LDAP modifications after checking
/// each value against its syntax. Values are read and written as the admin, so Active Directory's permissions apply on top.
/// </summary>
public sealed partial class AdminAttributeSheets(AdminObjects objects, AdminSchemaCache schemaCache, AdminSelfChanges selfChanges, IOptionsMonitor<AdminPolicy> policy)
{
    /// <summary>The most values shown of one attribute (a group's members are paged in the Members tab instead).</summary>
    public const int MaxValuesShown = 1000;

    /// <summary>Binary values show at most this many bytes as hex.</summary>
    public const int MaxBinaryBytesShown = 256;

    private static readonly IReadOnlyList<string> HeadAttributes =
        [.. AdminObjects.SummaryAttributes, "allowedAttributes", "allowedAttributesEffective"];

    /// <summary>
    /// Reads the object's head (classes, allowed and writable attributes) and then the readable values, all as the admin.
    /// With <paramref name="only"/>, just those attributes are listed and read (for the user page's Account and Organization tabs).
    /// </summary>
    public async Task<AdminSheetSource?> ReadAsync(DirectoryAccount admin, AdminTarget target, CancellationToken cancellationToken, IReadOnlyCollection<string>? only = null)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(target);
        if (await objects.ReadInDomainAsync(admin, target, objects.Rules.Without(HeadAttributes), AdminObjects.MaxValues, cancellationToken) is not { } head ||
            AdminObjects.ToSummary(head) is not { } summary)
        {
            return null;
        }

        Operations.AuditScope.AddTarget(summary.Id, AdminObjectText.SidText(head.Bytes("objectSid")));
        var schema = await schemaCache.GetAsync(admin, cancellationToken);
        if (schema.ClassCount == 0)
        {
            // Without the schema nothing can be described, and an empty attribute list would ask LDAP for everything.
            throw new InvalidOperationException("The directory schema couldn't be read.");
        }

        var (allowed, required) = schema.AllowedFor(head.Texts("objectClass"));
        var all = new HashSet<string>(allowed, StringComparer.OrdinalIgnoreCase);
        all.UnionWith(head.Texts("allowedAttributes"));
        if (only is not null)
        {
            all.IntersectWith(only);
        }
        var neverRead = objects.Rules.NeverRead;
        var names = all.Where(name => schema.Attribute(name) is { } attribute && AdminAttributeRules.IsReadable(attribute, neverRead)).ToList();
        var values = names.Count == 0 ? new AdminEntry(head.DistinguishedName, []) :
            await objects.ReadInDomainAsync(admin, AdminTarget.FromGuid(summary.Id), names, MaxValuesShown, cancellationToken);
        if (values is null)
        {
            return null;
        }

        var sid = AdminObjectText.SidText(head.Bytes("objectSid"));
        return new AdminSheetSource(
            summary,
            head,
            values,
            schema,
            all,
            required,
            new HashSet<string>(head.Texts("allowedAttributesEffective"), StringComparer.OrdinalIgnoreCase),
            AdminObjectText.IsCriticalObject(summary.Kind, head.DistinguishedName, sid, summary.SamAccountName, head.Number("userAccountControl"),
                DirectoryText.AccountAttributeText.IsCriticalSystemObject(head.Text("isCriticalSystemObject"))));
    }

    /// <summary>
    /// Why nothing on the object can be changed here, or null when its attributes can be edited (as far as SHIP goes). With
    /// <paramref name="curated"/> (the user page's Account and Organization tabs, which edit a fixed list of attributes) the
    /// All attributes switch (<see cref="AdminPolicy.AllowAttributeEditing"/>) doesn't apply. With <paramref name="editor"/>
    /// (the admin, when the sheet is for a user's tabs), the admin's own account follows <see cref="AdminSelfChanges"/>.
    /// </summary>
    public string? EditingNote(AdminSheetSource source, bool curated = false, AdminSession? editor = null)
    {
        ArgumentNullException.ThrowIfNull(source);
        var current = policy.CurrentValue;
        return source.IsCritical ? "SHIP never changes this object. It's critical to the domain (for example krbtgt, a domain controller or a system container)."
            : !curated && !current.AllowAttributeEditing ? "Editing attributes is turned off in the broker policy."
            : source.Summary.IsProtected && !current.AllowProtectedAccounts && !IsOwnAccount(source, editor) ? "This is a protected account, and changes to protected accounts are turned off on this broker."
            : null;
    }

    /// <summary>Whether the sheet is the admin's own account and they may change it here (<see cref="AdminSelfChanges.Applies"/>).</summary>
    public bool IsOwnAccount(AdminSheetSource source, AdminSession? editor)
    {
        ArgumentNullException.ThrowIfNull(source);
        return selfChanges.Applies(editor, source.Summary.Id, AdminObjectText.SidText(source.Head.Bytes("objectSid")));
    }

    public AdminAttributeSheet Build(AdminSheetSource source, bool curated = false, AdminSession? editor = null)
    {
        ArgumentNullException.ThrowIfNull(source);
        var note = EditingNote(source, curated, editor);
        var self = IsOwnAccount(source, editor);
        var isSelf = editor is not null && AdminSelfChanges.IsSelf(editor, source.Summary.Id, AdminObjectText.SidText(source.Head.Bytes("objectSid")));
        var neverRead = objects.Rules.NeverRead;
        var hidden = objects.Rules.Hidden;
        var readOnly = policy.CurrentValue.ReadOnly;
        var rdn = RdnType(source.Head.DistinguishedName);
        var guards = AdminGroupGuards(source);
        var attributes = source.Allowed
            .Order(StringComparer.OrdinalIgnoreCase)
            .Select(name => Describe(source, name, note, neverRead, hidden, readOnly, rdn, self, isSelf ? SelfReason(name) : null, guards))
            .ToList();
        return new AdminAttributeSheet(source.Summary, source.IsCritical, note, attributes);
    }

    /// <summary>Why an attribute of the admin's own account isn't changed here, whatever the admin's permissions.</summary>
    private string? SelfReason(string name) =>
        string.Equals(name, "primaryGroupID", StringComparison.OrdinalIgnoreCase)
            ? "It's your own account: changing your primary group could take you out of the admin group. Ask another admin."
            : !selfChanges.Allowed && AdminSelfChanges.LockoutAttributes.Contains(name)
                ? "It's your own account, so SHIP doesn't change it here: you could lock yourself out."
                : null;

    /// <summary>
    /// For the group <see cref="AdminPolicy.Group"/> names: the attributes SHIP never changes on it, with why. Its type (a
    /// distribution group isn't in anyone's sign-in token, so no admin would get in), and its sAMAccountName when the policy
    /// finds it by that.
    /// </summary>
    private Dictionary<string, string> AdminGroupGuards(AdminSheetSource source)
    {
        var guards = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var configured = policy.CurrentValue.Group?.Trim();
        if (source.Summary.Kind != AdminObjectKind.Group || string.IsNullOrEmpty(configured))
        {
            return guards;
        }

        var bySam = string.Equals(configured, source.Summary.SamAccountName, StringComparison.OrdinalIgnoreCase);
        if (!bySam && !AdminDirectoryText.SameDn(configured, source.Head.DistinguishedName))
        {
            return guards;
        }

        guards["groupType"] = "This is the group that runs the directory admin console, and changing its type could shut every admin out, so SHIP doesn't change it.";
        if (bySam)
        {
            guards["sAMAccountName"] =
                "This is the group that runs the directory admin console, and the broker policy finds it by this name, so SHIP doesn't change it. Change Admin:Group in Settings first.";
        }

        return guards;
    }

    private static AdminAttributeRow Describe(
        AdminSheetSource source, string name, string? note, IReadOnlySet<string> neverRead, IReadOnlySet<string> hidden, IReadOnlySet<string> readOnly, string? rdn, bool self,
        string? selfReason, Dictionary<string, string> guards)
    {
        var schema = source.Schema.Attribute(name);
        var syntax = schema is null ? AdminAttributeSyntax.Other : AdminAttributeRules.SyntaxOf(schema);
        var format = AdminAttributeRules.FormatOf(name, syntax);
        var loaded = schema is not null && AdminAttributeRules.IsReadable(schema, neverRead);
        var values = loaded ? Decode(source.Values, schema!.Name, syntax, format) : [];
        var truncated = loaded && (source.Values.IsTruncated(name) || source.Values.Raw(name).Count > MaxValuesShown);

        var reason = schema switch
        {
            null => "It isn't in the schema SHIP read; reload the page later.",
            _ when hidden.Contains(name) => "Hidden by the broker policy.",
            _ when neverRead.Contains(name) => "SHIP never reads secrets such as passwords, security answers and authenticator secrets.",
            _ when syntax == AdminAttributeSyntax.SecurityDescriptor => "Permissions aren't shown here.",
            { IsConstructed: true } when !loaded => "Active Directory computes it when asked; SHIP doesn't load it here.",
            _ when note is not null => note,
            { IsConstructed: true } => "Active Directory computes it.",
            { IsBackLink: true } => "It's a back link: change it from the other object (for example the group's members).",
            { IsSystemOnly: true } => "Only Active Directory changes it.",
            _ when selfReason is not null => selfReason,
            _ when string.Equals(name, "member", StringComparison.OrdinalIgnoreCase) => "Change members in the Members tab, where SHIP checks each one.",
            _ when guards.TryGetValue(name, out var guard) => guard,
            _ when string.Equals(name, rdn, StringComparison.OrdinalIgnoreCase) || string.Equals(name, "name", StringComparison.OrdinalIgnoreCase) =>
                "It's the object's name: use Rename on the object's page.",
            _ when AdminAttributeRules.NeverWrite.Contains(name) => "SHIP doesn't change it here.",
            _ when readOnly.Contains(name) => "Read-only in the broker policy.",
            _ when !AdminAttributeRules.IsEditable(syntax) => "SHIP shows this kind of value but doesn't edit it.",
            _ when !source.Effective.Contains(name) => "Active Directory doesn't let you change it.",
            _ => null,
        };

        return new AdminAttributeRow(
            name,
            syntax,
            format,
            schema?.IsSingleValued ?? false,
            source.Required.Contains(name),
            values,
            truncated,
            loaded,
            reason is null,
            reason,
            reason is null && (AdminAttributeRules.NeedRecentSignIn.Contains(name) || AdminAttributeRules.SignInNames.Contains(name) || source.Summary.IsProtected || self),
            schema?.RangeLower,
            schema?.RangeUpper);
    }

    private static List<AdminAttributeValue> Decode(AdminEntry entry, string name, AdminAttributeSyntax syntax, AdminAttributeFormat format) =>
        [.. entry.Raw(name).Take(MaxValuesShown).Select(raw => Decode(raw, syntax, format))];

    private static AdminAttributeValue Decode(byte[] raw, AdminAttributeSyntax syntax, AdminAttributeFormat format)
    {
        switch (syntax)
        {
            case AdminAttributeSyntax.DistinguishedName:
                var link = AdminObjectText.ParseLink(Encoding.UTF8.GetString(raw));
                return new AdminAttributeValue(link.DistinguishedName, link.Id);
            case AdminAttributeSyntax.Sid:
                return AdminObjectText.SidText(raw) is { } sid ? new AdminAttributeValue(sid) : Hex(raw);
            case AdminAttributeSyntax.OctetString:
                return format == AdminAttributeFormat.UniqueId && raw.Length == 16 ? new AdminAttributeValue(new Guid(raw).ToString("D")) : Hex(raw);
            default:
                return new AdminAttributeValue(Encoding.UTF8.GetString(raw));
        }

        static AdminAttributeValue Hex(byte[] bytes) =>
            new(Convert.ToHexString(bytes, 0, Math.Min(bytes.Length, MaxBinaryBytesShown)), Length: bytes.Length);
    }

    /// <summary>The attribute naming the object in its DN (cn, ou, dc...), which only a rename changes.</summary>
    private static string? RdnType(string distinguishedName) =>
        distinguishedName.IndexOf('=', StringComparison.Ordinal) is var equals and > 0 ? distinguishedName[..equals].Trim() : null;

    /// <summary>
    /// Checks every edit against the sheet (the attribute is writable, values to remove are there, values to add fit the
    /// syntax and its range, single-valued attributes stay single) and turns it into a modification. DN values to add are
    /// objectGUIDs, looked up as the admin by <paramref name="resolve"/>; a DN from the portal is never written.
    /// </summary>
    public async Task<AdminEditPlan> PlanAsync(
        AdminSheetSource source, IReadOnlyList<AdminAttributeEdit> edits, Func<Guid, Task<string?>> resolve, bool curated = false, AdminSession? editor = null)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(edits);
        ArgumentNullException.ThrowIfNull(resolve);
        var sheet = Build(source, curated, editor);
        if (sheet.EditingNote is { } note)
        {
            return AdminEditPlan.Refused(source.IsCritical ? AdminErrorCodes.ProtectedAccount : AdminErrorCodes.EditingDisabled, note, note);
        }

        var attributes = sheet.Attributes.ToDictionary(attribute => attribute.Name, StringComparer.OrdinalIgnoreCase);
        var guards = AdminGroupGuards(source);
        var modifications = new List<AdminModification>();
        var needsRecentSignIn = false;
        foreach (var edit in edits)
        {
            if (!attributes.TryGetValue(edit.Name, out var attribute))
            {
                return AdminEditPlan.Refused(AdminErrorCodes.NotEditable, $"{edit.Name} isn't an attribute of this object.", $"{edit.Name} isn't allowed on the object");
            }

            if (guards.TryGetValue(attribute.Name, out var guard))
            {
                return AdminEditPlan.Refused(AdminErrorCodes.SelfAction, guard, $"the admin group's {attribute.Name}");
            }

            if (!attribute.IsWritable)
            {
                return AdminEditPlan.Refused(AdminErrorCodes.NotEditable, $"{attribute.Name} can't be changed here. {attribute.ReadOnlyReason}", $"{attribute.Name} isn't editable: {attribute.ReadOnlyReason}");
            }

            var schema = source.Schema.Attribute(attribute.Name)!;
            var isDn = attribute.Syntax == AdminAttributeSyntax.DistinguishedName;
            var comparer = isDn || attribute.Syntax != AdminAttributeSyntax.Text || schema.Syntax != "2.5.5.3" ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
            var current = source.Values.Raw(attribute.Name).Select(raw => (Raw: raw, Value: Decode(raw, attribute.Syntax, attribute.Format))).ToList();

            var remove = new List<byte[]>();
            foreach (var text in edit.Remove)
            {
                var match = current.FindIndex(value => comparer.Equals(value.Value.Text, text));
                if (match < 0)
                {
                    return AdminEditPlan.Refused(AdminErrorCodes.ChangedMeanwhile,
                        $"{attribute.Name} changed since you opened it. Reload and try again.", $"a value to remove from {attribute.Name} isn't there");
                }

                remove.Add(isDn ? Encoding.UTF8.GetBytes(current[match].Value.Text) : current[match].Raw);
                current.RemoveAt(match);
            }

            var add = new List<byte[]>();
            var added = new HashSet<string>(comparer);
            foreach (var text in edit.Add)
            {
                string? encoded;
                if (isDn)
                {
                    encoded = Guid.TryParseExact(text?.Trim(), "D", out var id) && id != Guid.Empty ? await resolve(id) : null;
                    if (encoded is null)
                    {
                        return Invalid(attribute.Name, "That object doesn't exist, or you can't see it.");
                    }
                }
                else
                {
                    var result = Encode(attribute.Syntax, schema, text);
                    if (result.Message is { } message)
                    {
                        return Invalid(attribute.Name, message);
                    }

                    encoded = result.Value!;
                }

                if (!added.Add(encoded) || current.Any(value => comparer.Equals(value.Value.Text, encoded)))
                {
                    return Invalid(attribute.Name, "It already has that value.");
                }

                add.Add(Encoding.UTF8.GetBytes(encoded));
            }

            if (attribute.IsSingleValued && current.Count + add.Count > 1)
            {
                return Invalid(attribute.Name, "It holds a single value. Replace the current value instead of adding another.");
            }

            if (attribute.IsRequired && current.Count + add.Count == 0)
            {
                return Invalid(attribute.Name, "It's required, so it can't be cleared.");
            }

            if (remove.Count + add.Count > 0)
            {
                modifications.Add(new AdminModification(attribute.Name, remove, add));
                needsRecentSignIn |= attribute.NeedsRecentSignIn;
            }
        }

        return modifications.Count == 0
            ? AdminEditPlan.Refused(BrokerErrorCodes.InvalidRequest, "There's nothing to change.", "the edits change nothing")
            : new AdminEditPlan(modifications, needsRecentSignIn, null);

        static AdminEditPlan Invalid(string name, string message) =>
            AdminEditPlan.Refused(AdminErrorCodes.InvalidValue, $"{name}: {message}", $"a value for {name} doesn't fit: {message}");
    }

    // A date and time written out (2026-12-18 12:00), taken as UTC unless it says otherwise. Never the attributes' own
    // compact forms, which only their exact parsers read.
    private static DateTimeOffset? FreeFormTime(string text) =>
        !text.Trim().All(c => char.IsAsciiDigit(c) || c is 'Z' or '.') &&
        DateTimeOffset.TryParse(text.Trim(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed)
            ? parsed
            : null;

    /// <summary>
    /// A value for an attribute that isn't on a sheet yet (a new object), checked the way the editor checks it: the encoded
    /// value, or null with the reason it doesn't fit.
    /// </summary>
    internal static string? EncodeValue(AttributeDefinition schema, string? text, out string? problem)
    {
        ArgumentNullException.ThrowIfNull(schema);
        var result = Encode(AdminAttributeRules.SyntaxOf(schema), schema, text);
        problem = result.Message;
        return result.Value;
    }

    /// <summary>A value as Active Directory stores it, or the reason it doesn't fit. Object templates check their values with it too.</summary>
    internal static EncodeResult Encode(AdminAttributeSyntax syntax, AttributeDefinition schema, string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return Fail("Values can't be empty. To clear it, remove the value.");
        }

        switch (syntax)
        {
            case AdminAttributeSyntax.Text:
                if (text.Any(c => char.IsControl(c) && c is not ('\t' or '\r' or '\n')))
                {
                    return Fail("It contains control characters.");
                }

                if (schema.Syntax == "2.5.5.6" && !text.All(c => char.IsAsciiDigit(c) || c == ' '))
                {
                    return Fail("It takes digits and spaces only.");
                }

                if (schema.Syntax == "2.5.5.5" && !text.All(char.IsAscii))
                {
                    return Fail("It takes plain ASCII characters only.");
                }

                return InRange(text.Length, schema, "characters") ?? Valid(text);

            case AdminAttributeSyntax.Number:
                return int.TryParse(text.Trim(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var number)
                    ? InRange(number, schema, null) ?? Valid(number.ToString(CultureInfo.InvariantCulture))
                    : Fail("It takes a whole number.");

            case AdminAttributeSyntax.LargeNumber:
                return long.TryParse(text.Trim(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var large)
                    ? InRange(large, schema, null) ?? Valid(large.ToString(CultureInfo.InvariantCulture))
                    : Fail("It takes a whole number.");

            case AdminAttributeSyntax.Boolean:
                return text.Trim().ToUpperInvariant() is "TRUE" or "FALSE" ? Valid(text.Trim().ToUpperInvariant()) : Fail("It takes TRUE or FALSE.");

            case AdminAttributeSyntax.UtcTime:
                // The attribute's own form (yyMMddHHmm[ss]Z, as the date picker writes it), or a date and time written out.
                return (AdminObjectText.UtcTime(text.Trim()) ?? FreeFormTime(text)) is not { } utcTime
                    ? Fail("It takes a date and time.")
                    : AdminObjectText.ToUtcTime(utcTime) is { } utcText ? Valid(utcText) : Fail("It takes a date from 1950 to 2049.");

            case AdminAttributeSyntax.GeneralizedTime:
                return (AdminObjectText.GeneralizedTime(text.Trim()) ?? FreeFormTime(text)) is not { } generalized
                    ? Fail("It takes a date and time.")
                    : Valid(generalized.UtcDateTime.ToString("yyyyMMddHHmmss'.0Z'", CultureInfo.InvariantCulture));

            case AdminAttributeSyntax.ObjectIdentifier:
                return ObjectIdentifier().IsMatch(text.Trim()) ? Valid(text.Trim()) : Fail("It takes an OID (like 1.2.840.113556.1.4.803) or an LDAP name.");

            default:
                return Fail("SHIP doesn't edit this kind of value.");
        }

        static EncodeResult Valid(string value) => new(value, null);
    }

    private static EncodeResult Fail(string message) => new(null, message);

    private static EncodeResult? InRange(long value, AttributeDefinition schema, string? unit)
    {
        var what = unit is null ? string.Empty : " " + unit;
        return value < schema.RangeLower ? Fail($"It takes at least {schema.RangeLower}{what}.")
            : value > schema.RangeUpper ? Fail($"It takes at most {schema.RangeUpper}{what}.")
            : null;
    }

    [GeneratedRegex(@"\A([0-2](\.[0-9]{1,10}){1,32}|[A-Za-z][A-Za-z0-9-]{0,127})\z", RegexOptions.CultureInvariant)]
    private static partial Regex ObjectIdentifier();

    /// <summary>An encoded value (when <see cref="Message"/> is null) or why the text doesn't fit.</summary>
    internal sealed record EncodeResult(string? Value, string? Message);
}

/// <summary>Edits turned into modifications, or the reason they're refused.</summary>
public sealed record AdminEditPlan(IReadOnlyList<AdminModification> Modifications, bool NeedsRecentSignIn, (string Code, string Message, string Reason)? Refusal)
{
    public static AdminEditPlan Refused(string code, string message, string reason) => new([], false, (code, message, reason));
}
