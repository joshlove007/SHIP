using Ship.Broker.Core.PwmImport;
using Ship.Channel;

namespace Ship.Broker;

/// <summary>
/// <c>ship-broker import-pwm &lt;file&gt; --dry-run</c>: shows what a PwmConfiguration.xml would change, without the portal.
/// It never saves anything: changes are made in Settings (Import from PWM), where they get the usual checks and audit.
/// </summary>
internal static class ImportPwmCommand
{
    public static async Task<int> RunAsync(string path, bool dryRun)
    {
        if (!dryRun)
        {
            await Console.Error.WriteLineAsync("Only --dry-run is supported here. To import, use Settings, Import from PWM, in the SHIP portal: it shows the same preview and saves what you pick.");
            return 1;
        }

        byte[] file;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                await Console.Error.WriteLineAsync($"'{path}' doesn't exist.");
                return 1;
            }

            if (info.Length > PwmImportRequest.MaxBytes)
            {
                await Console.Error.WriteLineAsync($"'{path}' is larger than {PwmImportRequest.MaxBytes / (1024 * 1024)} MB, so it isn't a PWM configuration SHIP can read.");
                return 1;
            }

            file = await File.ReadAllBytesAsync(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            await Console.Error.WriteLineAsync($"'{path}' couldn't be read: {ex.Message}");
            return 1;
        }

        PwmImportPlan plan;
        try
        {
            plan = PwmImportMapper.Map(PwmConfiguration.Read(file));
        }
        catch (PwmConfigurationException ex)
        {
            await Console.Error.WriteLineAsync(ex.Message);
            return 1;
        }
        finally
        {
            Array.Clear(file);
        }

        Console.WriteLine($"PWM configuration {(plan.PwmVersion is null ? string.Empty : $"(PWM {plan.PwmVersion}) ")}read. Nothing was changed.");
        Console.WriteLine();
        Console.WriteLine("SHIP settings it can set (* = picked to start with in Settings, before comparing with the current values):");
        foreach (var proposal in plan.Proposals)
        {
            var value = proposal.Setting == "Logo" ? "an image" : PwmImportMapper.Describe(proposal.Value);
            Console.WriteLine($"  {(proposal.Recommended ? '*' : ' ')} {proposal.Section}:{proposal.Setting} = {value}   (from {string.Join(", ", proposal.From)})");
            if (proposal.Note is { } note)
            {
                Console.WriteLine($"      {note}");
            }
        }

        foreach (var (kind, title) in new[]
                 {
                     (PwmImportNoteKind.NotImported, "Not imported:"), (PwmImportNoteKind.Secret, "Secrets (never imported):"),
                     (PwmImportNoteKind.AlreadyMatches, "Already the same in SHIP:"),
                 })
        {
            var notes = plan.Notes.Where(note => note.Kind == kind).ToList();
            if (notes.Count == 0)
            {
                continue;
            }

            Console.WriteLine();
            Console.WriteLine(title);
            foreach (var note in notes)
            {
                Console.WriteLine($"  [{note.Area}] {note.PwmSetting}{(note.PwmValue is null ? string.Empty : $" = {note.PwmValue}")}: {note.Reason}");
            }
        }

        if (plan.Unused.Count > 0)
        {
            Console.WriteLine();
            Console.WriteLine($"Other PWM settings SHIP has nothing for ({plan.Unused.Count}): {string.Join(", ", plan.Unused)}");
        }

        Console.WriteLine();
        Console.WriteLine("To import, open Settings in the SHIP portal and choose Import from PWM.");
        return 0;
    }
}
