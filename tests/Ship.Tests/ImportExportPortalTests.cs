using System.Net;
using System.Security.Claims;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.ImportExport;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class ImportExportPortalTests
{
    private static readonly Dictionary<string, string?> AdminPolicy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    private static readonly AdminImportExportOptions Options = new(true, [AdminObjectKind.User, AdminObjectKind.Group], ["title", "department", "mail", "givenName", "sn"], 500, 5000, false);

    [Fact]
    public void The_csv_reader_takes_what_spreadsheets_write()
    {
        var file = CsvReader.Read("\uFEFFName,Note,Groups\r\n\"Quinn, Nora\",\"Said \"\"hi\"\"\nthen left\",Staff;Sales\r\n\r\nBob,,\nCat\n", 10);

        Assert.Null(file.Problem);
        Assert.Equal(',', file.Delimiter);
        Assert.Equal(["Name", "Note", "Groups"], file.Header);
        Assert.Equal(3, file.Records.Count);
        Assert.Equal(2, file.Records[0].Line);
        Assert.Equal(["Quinn, Nora", "Said \"hi\"\nthen left", "Staff;Sales"], file.Records[0].Cells);
        // The record after a value with a line break starts two lines on; an empty line is skipped; a short row is padded.
        Assert.Equal(5, file.Records[1].Line);
        Assert.Equal(["Cat", "", ""], file.Records[2].Cells);
    }

    [Fact]
    public void Escaped_quotes_count_toward_a_values_length_and_a_lone_cr_inside_quotes_is_a_line()
    {
        var quotes = CsvReader.Read("a\n\"" + string.Concat(Enumerable.Repeat("\"\"", CsvReader.MaxCellLength + 1)) + "\"\n", 10);
        var lines = CsvReader.Read("a,b\r\"x\ry\",1\r\"p\r\nq\",2\rz,3\r", 10);

        Assert.Contains("Line 2: a value is longer than", quotes.Problem, StringComparison.Ordinal);
        Assert.Null(lines.Problem);
        Assert.Equal([2, 4, 6], lines.Records.Select(record => record.Line));
        Assert.Equal("x\ry", lines.Records[0].Cells[0]);
    }

    [Theory]
    [InlineData("a;b;c\n1;\"2;3\";4\n", ';')]
    [InlineData("a\tb\tc\n1\t2;3\t4\n", '\t')]
    [InlineData("a,b,c\n1,2,3\n", ',')]
    public void The_delimiter_is_the_one_the_heading_line_uses(string text, char delimiter)
    {
        var file = CsvReader.Read(text, 10);

        Assert.Equal(delimiter, file.Delimiter);
        Assert.Equal(3, Assert.Single(file.Records).Cells.Count);
    }

    [Theory]
    [InlineData("a,b\n\"1,2\n", "never closed")]
    [InlineData("a,b\n1,2,3\n", "more values than there are headings")]
    [InlineData("a,A\n1,2\n", "used twice")]
    [InlineData("a,,c\n1,2,3\n", "no name")]
    [InlineData("a\n\"x\"y\n", "after a closing quote")]
    [InlineData("a\n1\n2\n3\n", "more than 2 rows")]
    [InlineData("", "empty")]
    public void A_file_that_cant_be_read_says_why_rather_than_guessing(string text, string problem)
    {
        var file = CsvReader.Read(text, 2);

        Assert.Contains(problem, file.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public void Columns_are_guessed_from_their_headings_each_target_once()
    {
        var create = ImportMapping.Targets(AdminImportMode.CreateUsers, Options);
        var update = ImportMapping.Targets(AdminImportMode.Update, Options);
        string[] header = ["First Name", "Last name", "E-mail", "Username", "Job title", "Groups", "Password", "Job_Title", "distinguishedName"];

        var forCreate = ImportMapping.Guess(header, AdminImportMode.CreateUsers, AdminImportMatch.SamAccountName, create);
        var forUpdate = ImportMapping.Guess(header, AdminImportMode.Update, AdminImportMatch.SamAccountName, update);
        var withPasswords = ImportMapping.Guess(header, AdminImportMode.CreateUsers, AdminImportMatch.SamAccountName,
            ImportMapping.Targets(AdminImportMode.CreateUsers, Options with { AllowPasswordColumn = true }));

        Assert.Equal(["a:givenName", "a:sn", "a:mail", "a:sAMAccountName", "a:title", "AddToGroups", "Ignore", "Ignore", "Ignore"], forCreate.Select(target => target.Id));
        Assert.Equal(["a:givenName", "a:sn", "a:mail", "Key", "a:title", "AddToGroups", "Ignore", "Ignore", "Ignore"], forUpdate.Select(target => target.Id));
        Assert.Equal(ImportTargetKind.Password, withPasswords[6].Kind);
        Assert.DoesNotContain(update, target => target.Kind == ImportTargetKind.Password);
    }

    [Fact]
    public void Columns_that_go_nowhere_are_named_and_a_column_for_the_place_is_recognized()
    {
        string[] header = ["Username", "OU", "Shoe size"];
        var mapping = ImportMapping.Guess(header, AdminImportMode.CreateUsers, AdminImportMatch.SamAccountName, ImportMapping.Targets(AdminImportMode.CreateUsers, Options));

        var leftOut = ImportMapping.LeftOut(header, mapping);

        Assert.Equal(["OU", "Shoe size"], leftOut);
        Assert.True(ImportMapping.NamesAPlace(leftOut));
        Assert.False(ImportMapping.NamesAPlace(["Shoe size"]));
    }

    // The file the Import page offers must import as it is.
    [Fact]
    public async Task Every_column_of_the_sample_file_has_somewhere_to_go()
    {
        using var factory = new PortalFactory();
        using var client = factory.CreateClient();
        var file = CsvReader.Read(await client.GetStringAsync(new Uri("/import-sample.csv", UriKind.Relative), TestContext.Current.CancellationToken), 10);

        var mapping = ImportMapping.Guess(file.Header, AdminImportMode.CreateUsers, AdminImportMatch.SamAccountName, ImportMapping.Targets(AdminImportMode.CreateUsers, Options));

        Assert.Equal(2, file.Records.Count);
        Assert.Empty(ImportMapping.LeftOut(file.Header, mapping));
    }

    [Fact]
    public void Rows_carry_the_mapped_values_groups_and_key_and_a_mapping_that_cant_work_says_so()
    {
        var file = CsvReader.Read("user,title,groups,leave\nann.example, Engineer ,\"Staff; Sales|Staff\",Old\n", 10);
        ImportTarget[] mapping = [new(ImportTargetKind.Key), new(ImportTargetKind.Attribute, "title"), new(ImportTargetKind.AddToGroups), new(ImportTargetKind.RemoveFromGroups)];

        var (rows, problem) = ImportMapping.Rows(file, mapping, AdminImportMode.Update);
        var noKey = ImportMapping.Rows(file, [ImportTarget.Ignore, mapping[1], mapping[2], mapping[3]], AdminImportMode.Update).Problem;
        var twice = ImportMapping.Rows(file, [mapping[0], mapping[1], mapping[1], mapping[3]], AdminImportMode.Update).Problem;

        Assert.Null(problem);
        var row = Assert.Single(rows);
        Assert.Equal(2, row.Line);
        Assert.Equal("ann.example", row.Key);
        Assert.Equal("Engineer", row.Values["title"]);
        Assert.Equal(["Staff", "Sales"], row.AddToGroups);
        Assert.Equal(["Old"], row.RemoveFromGroups);
        Assert.Contains("finds each object", noKey, StringComparison.Ordinal);
        Assert.Contains("Two columns", twice, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("plain value", true)]
    [InlineData("", true)]
    [InlineData(" leading space", false)]
    [InlineData("trailing space ", false)]
    [InlineData(":colon", false)]
    [InlineData("<less-than", false)]
    [InlineData("Zoë", false)]
    [InlineData("two\nlines", false)]
    [InlineData("a:b<c", true)]
    public void Ldif_writes_only_safe_strings_as_they_are(string value, bool safe)
    {
        Assert.Equal(safe, ExportFiles.IsSafeString(value));
        Assert.Equal(safe ? $"title: {value}\n" : $"title:: {Convert.ToBase64String(Encoding.UTF8.GetBytes(value))}\n", ExportFiles.LdifLine("title", value));
    }

    [Fact]
    public void Ldif_records_fold_long_lines_and_keep_binary_values_as_their_bytes()
    {
        var id = Guid.NewGuid();
        var row = new AdminExportRow(id, AdminObjectKind.User, "CN=Zoë Long,OU=Staff,DC=example,DC=test",
        [
            new AdminExportValues([id.ToString("D")], [Convert.ToBase64String(id.ToByteArray())]),
            new AdminExportValues([new string('d', 120)]),
            AdminExportValues.None,
        ]);

        var text = ExportFiles.LdifRecords(["objectGUID", "description", "title"], [row]);
        var lines = text.Split('\n');

        Assert.StartsWith("dn:: ", lines[0], StringComparison.Ordinal);
        Assert.Equal("CN=Zoë Long,OU=Staff,DC=example,DC=test", Encoding.UTF8.GetString(Convert.FromBase64String(lines[0][5..])));
        Assert.Equal($"objectGUID:: {Convert.ToBase64String(id.ToByteArray())}", lines[1]);
        Assert.Equal(76, lines[2].Length);
        Assert.StartsWith(" ", lines[3], StringComparison.Ordinal);
        Assert.Equal($"description: {new string('d', 120)}", lines[2] + lines[3][1..]);
        Assert.DoesNotContain("title", text, StringComparison.Ordinal);
        Assert.EndsWith("\n\n", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Csv_exports_and_results_never_hand_a_spreadsheet_a_formula_and_passwords_only_when_asked()
    {
        var row = new AdminExportRow(Guid.NewGuid(), AdminObjectKind.User, "CN=Evil,DC=example,DC=test",
            [new AdminExportValues(["=HYPERLINK(\"http://evil\")"]), new AdminExportValues(["+1 555", "-2"]), new AdminExportValues(["@SUM(A1)"])]);
        AdminImportOutcome[] outcomes = [new(2, AdminImportOutcomeState.Done, "=cmd|' /C calc'!A0", Guid.NewGuid(), "Created.", NewPassword: "Secret-Pass-1")];
        AdminImportPreviewRow[] rows =
        [
            new(2, AdminImportRowAction.Create, "=cmd|' /C calc'!A0", null, ["New user"]),
            new(3, AdminImportRowAction.Skip, "Ann Example", null, [], "Someone already signs in with this name."),
        ];
        var applied = outcomes.ToDictionary(outcome => outcome.Line);

        var csv = ExportFiles.CsvRows([row]);
        var report = ImportMapping.Report(rows, applied, passwords: false);
        var withPasswords = ImportMapping.Report(rows, applied, passwords: true);

        Assert.Equal("\"CN=Evil,DC=example,DC=test\",\"'=HYPERLINK(\"\"http://evil\"\")\",\"'+1 555; -2\",\"'@SUM(A1)\"\r\n", csv);
        Assert.StartsWith("\uFEFF\"Line\"", report, StringComparison.Ordinal);
        Assert.Contains("\"'=cmd|' /C calc'!A0\"", report, StringComparison.Ordinal);
        Assert.DoesNotContain("Secret-Pass-1", report, StringComparison.Ordinal);
        Assert.Contains("\"3\",\"Skipped\",\"Ann Example\",\"\",\"Someone already signs in with this name.\"", report, StringComparison.Ordinal);
        Assert.Contains("\"Secret-Pass-1\"", withPasswords, StringComparison.Ordinal);
        Assert.DoesNotContain("Secret-Pass-1", outcomes[0].ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Exports_download_as_csv_or_ldif_for_the_admin_the_link_was_made_for()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        portal.Directory.AddQueryUser(1, "Evil Example", "svc.evil", values: [("title", "=HYPERLINK(\"http://evil\")")]);
        var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        var ct = TestContext.Current.CancellationToken;
        var links = portal.Factory.Services.GetRequiredService<ExportLinks>();
        var jordan = Principal(FakeDirectory.Jordan.Sid);

        using var csv = await PortalWithBroker.PostDownloadAsync(browser, links.UrlFor(jordan, new ExportSpec(AdminObjectFilter.User, null, null, ["sAMAccountName", "title"], AdminExportFormat.Csv)));
        var csvText = await csv.Content.ReadAsStringAsync(ct);
        var ldif = await PortalWithBroker.DownloadStringAsync(browser, links.UrlFor(jordan, new ExportSpec(AdminObjectFilter.User, "bob", null, ["title"], AdminExportFormat.Ldif)));
        using var secret = await PortalWithBroker.PostDownloadAsync(browser, links.UrlFor(jordan, new ExportSpec(AdminObjectFilter.User, null, null, ["unicodePwd"], AdminExportFormat.Csv)));
        using var others = await PortalWithBroker.PostDownloadAsync(browser, links.UrlFor(Principal("S-1-5-21-1-2-3-4444"), new ExportSpec(AdminObjectFilter.User, null, null, ["title"], AdminExportFormat.Csv)));

        Assert.Equal(HttpStatusCode.OK, csv.StatusCode);
        Assert.Equal("text/csv", csv.Content.Headers.ContentType?.MediaType);
        Assert.Equal(Encoding.UTF8.GetPreamble(), (await csv.Content.ReadAsByteArrayAsync(ct))[..3]);
        Assert.StartsWith("\"distinguishedName\",\"sAMAccountName\",\"title\"", csvText.TrimStart('\uFEFF'), StringComparison.Ordinal);
        Assert.Contains("\"svc.evil\",\"'=HYPERLINK(\"\"http://evil\"\")\"", csvText, StringComparison.Ordinal);
        Assert.StartsWith("version: 1\n", ldif, StringComparison.Ordinal);
        Assert.Contains("title: Support Engineer\n", ldif, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Forbidden, secret.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, others.StatusCode);
    }

    [Fact]
    public void The_mapping_never_shows_a_password_and_a_file_too_big_for_one_request_is_caught_before_sending()
    {
        var file = CsvReader.Read("Name,Password,Initial PWD,Note\nNora,Hunter-22-x,Other-33-y,hello\n", 10);
        AdminImportRow[] small = [new(2, "a", new Dictionary<string, string> { ["title"] = "x" })];
        var big = Enumerable.Range(2, 2000).Select(line => new AdminImportRow(line, "a", new Dictionary<string, string> { ["info"] = new string('漢', 2000), ["description"] = new string('字', 2000) })).ToList();

        Assert.Equal("(hidden)", ImportMapping.Sample(file, 1, ImportTarget.Ignore));
        Assert.Equal("(hidden)", ImportMapping.Sample(file, 2, ImportTarget.Ignore));
        Assert.Equal("(hidden)", ImportMapping.Sample(file, 3, new ImportTarget(ImportTargetKind.Password)));
        Assert.Equal("Nora", ImportMapping.Sample(file, 0, ImportTarget.Ignore));
        Assert.True(ImportMapping.FitsOneRequest(small));
        Assert.False(ImportMapping.FitsOneRequest(big));
    }

    [Fact]
    public async Task Leaving_the_page_while_applying_lets_only_the_part_already_sent_finish_and_closes_the_plan()
    {
        var sent = new List<int>();
        var finished = 0;
        ImportRun? run = null;
        run = new ImportRun(
            part =>
            {
                sent.AddRange(part.Select(row => row.Line));
                // The admin leaves while the first part is being applied.
                run!.Stop();
                return Task.FromResult(new BrokerResult<AdminImportApplyResult>(
                    new AdminImportApplyResult([.. part.Select(row => new AdminImportOutcome(row.Line, AdminImportOutcomeState.Done, "x", null, "Created.", NewPassword: "Pw-1-xyzzy"))], 3, null), null, null));
            },
            () =>
            {
                finished++;
                return Task.FromResult(new BrokerResult<AdminImportSummary>(new AdminImportSummary(2, 0, 0, 0, 3), null, null));
            });

        await run.RunAsync([.. Enumerable.Range(2, 5).Select(line => new AdminImportApplyRow(line))], 2, () => { });

        Assert.Equal([2, 3], sent);
        Assert.Equal(1, finished);
        Assert.Equal(new AdminImportSummary(2, 0, 0, 0, 3), run.Summary);
        Assert.Equal(2, run.Outcomes.Count);
    }

    private static ClaimsPrincipal Principal(string sid) => new(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, sid)], "test"));
}
