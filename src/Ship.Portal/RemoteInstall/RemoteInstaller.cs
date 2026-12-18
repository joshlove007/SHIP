using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using Ship.Portal.Broker;

namespace Ship.Portal.RemoteInstall;

/// <summary>What the admin typed in "Install it for me". The password is copied into a <see cref="RemoteCredential"/> and not kept here.</summary>
/// <param name="UnlockedWith">Which setup code unlocked the page (<see cref="SetupCodeService.Unlock"/>); a newer code refuses it.</param>
internal sealed record RemoteInstallRequest(string? Host, string? Account, string? Password, bool AllowHttp, string? Token, string Client, long? UnlockedWith)
{
    public override string ToString() => $"RemoteInstallRequest {{ Host = {Host}, Account = {Account}, AllowHttp = {AllowHttp}, Client = {Client} }}";
}

/// <summary>
/// "Install it for me": signs in to a domain controller over WinRM with a domain admin account typed in once, runs the same
/// pinned one-line installer the setup page offers to paste (with this setup's pairing token), and streams its output. The
/// password lives in memory only while the install runs and is cleared when it ends, however it ends. One install at a time.
/// </summary>
/// <remarks>
/// HTTPS (port 5986) is always tried first. A certificate this portal doesn't trust is only used after the admin confirmed
/// its fingerprint, and the connection is pinned to it. HTTP (port 5985, every message encrypted with the NTLM session key)
/// is only used when HTTPS isn't there and the admin allowed it up front.
/// </remarks>
internal sealed partial class RemoteInstaller(
    IWinRmConnector connector,
    BrokerRelease release,
    SetupCodeService setup,
    EnrollmentService enrollment,
    IOptions<RemoteInstallOptions> options,
    TimeProvider timeProvider,
    ILogger<RemoteInstaller> logger)
{
    public static readonly TimeSpan ConfirmTimeout = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan InstallTimeout = TimeSpan.FromMinutes(20);

    private const string DirectLdapProblem = "SHIP is set up to use direct LDAP (or is being), so no broker can be paired with it.";

    private readonly Lock _gate = new();
    private RemoteInstallRun? _current;

    /// <summary>True when the setup page may offer it: turned on, and this portal knows its broker release.</summary>
    public bool IsAvailable => options.Value.Enabled && release.IsConfigured;

    /// <summary>The install running now or the last one, so a reloaded setup page can show it again.</summary>
    public RemoteInstallRun? Current
    {
        get
        {
            lock (_gate)
            {
                return _current;
            }
        }
    }

    /// <summary>Checks the request and starts the install in the background, or says why it can't.</summary>
    public RemoteInstallRun? TryStart(RemoteInstallRequest request, out string? problem)
    {
        ArgumentNullException.ThrowIfNull(request);
        problem = Check(request);
        RemoteCredential? credential = null;
        if (problem is null && !RemoteCredential.TryCreate(request.Account, request.Password, out credential, out problem))
        {
            credential = null;
        }

        if (problem is not null || credential is null)
        {
            LogRefused(logger, request.Client, problem ?? "no credential");
            return null;
        }

        var host = request.Host!.Trim();
        RemoteInstallRun run;
        lock (_gate)
        {
            // Checked again here, where the install becomes current: the switch to direct LDAP blocks pairing first and then
            // looks for a running install, so one of the two always sees the other.
            if (enrollment.IsBlocked)
            {
                credential.Dispose();
                problem = DirectLdapProblem;
                LogRefused(logger, request.Client, "direct LDAP is being set up or in use");
                return null;
            }

            if (_current is { IsFinished: false })
            {
                credential.Dispose();
                problem = "An install is already running. Wait for it to finish or cancel it.";
                LogRefused(logger, request.Client, "another install is running");
                return null;
            }

            run = new RemoteInstallRun(host, credential.DisplayName, timeProvider.GetUtcNow(), new CancellationTokenSource());
            _current = run;
        }

        LogStarted(logger, host, credential.DisplayName, request.Client);
        var command = release.InstallCommand(request.Token, unattended: true);
        _ = Task.Run(() => RunAsync(run, credential, request.AllowHttp, command, request.Token!));
        return run;
    }

    private string? Check(RemoteInstallRequest request)
    {
        if (!IsAvailable)
        {
            return "Installing for you isn't available on this portal. Paste the command instead.";
        }

        if (enrollment.IsBlocked)
        {
            return DirectLdapProblem;
        }

        if (!setup.IsSetupOpen)
        {
            return "A broker is already paired with this portal.";
        }

        if (setup.LockedReason(request.UnlockedWith) is { } locked)
        {
            return locked;
        }

        if (request.Token is null || !TokenPattern().IsMatch(request.Token))
        {
            return "Create the pairing command first.";
        }

        return WinRmTarget.IsValidHost(request.Host?.Trim())
            ? null
            : "Enter the domain controller's DNS name (for example dc01.example.local) or IP address.";
    }

    private async Task RunAsync(RemoteInstallRun run, RemoteCredential credential, bool allowHttp, string command, string token)
    {
        Outcome outcome;
        try
        {
            outcome = await InstallAsync(run, credential, allowHttp, command, token);
        }
        finally
        {
            // Cleared before the page learns the install ended.
            credential.Dispose();
        }

        run.Finish(outcome.Stage, outcome.Error, outcome.ExitCode);
        run.DisposeCancellation();
    }

    private async Task<Outcome> InstallAsync(RemoteInstallRun run, RemoteCredential credential, bool allowHttp, string command, string token)
    {
        using var timeout = new CancellationTokenSource(InstallTimeout, timeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(run.Cancellation, timeout.Token);
        var cancellationToken = linked.Token;
        var host = run.Host;
        try
        {
            var (target, refusal) = await ChooseTargetAsync(run, allowHttp, cancellationToken);
            if (target is null)
            {
                return refusal!;
            }

            run.Installing(!target.UseHttps);
            run.Note($"Signing in to {host} as {run.Account} over {(target.UseHttps ? "HTTPS" : "HTTP with encryption")}…");
            await using var transport = connector.Connect(target, credential);
            int exitCode;
            await using (var shell = await WinRmShell.OpenAsync(transport, target.Endpoint, cancellationToken))
            {
                run.Note($"Signed in. Running the SHIP broker {release.Version} installer on {host}…");
                var output = new InstallerOutput(run, token);
                exitCode = await shell.RunAsync("powershell.exe", PowerShellArguments(command), output.Add, cancellationToken);
                output.Flush();
            }

            if (exitCode != 0)
            {
                return Fail(host, $"The installer stopped with exit code {exitCode}. The output above says why; nothing after the failed step was done.", exitCode);
            }

            run.Note("The installer finished.");
            LogFinished(logger, host, target.UseHttps ? "HTTPS" : "HTTP");
            return new Outcome(RemoteInstallStage.Succeeded, null, 0);
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested && !run.Cancellation.IsCancellationRequested)
        {
            return Fail(host, $"The install didn't finish within {InstallTimeout.TotalMinutes:0} minutes, so SHIP stopped it. Check the SHIP Broker service on {host}.");
        }
        catch (OperationCanceledException)
        {
            LogCancelled(logger, host);
            return new Outcome(RemoteInstallStage.Cancelled, "Cancelled. If the installer had already started, check the SHIP Broker service on the DC.", null);
        }
        catch (WinRmException exception)
        {
            return Fail(host, Explain(exception, host));
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            LogUnexpected(logger, exception, host);
            return Fail(host, "Something went wrong talking to the domain controller. The portal's log has the details.");
        }
    }

    /// <summary>HTTPS when it answers (confirmed by the admin if its certificate isn't trusted), else HTTP if allowed.</summary>
    private async Task<(WinRmTarget? Target, Outcome? Refusal)> ChooseTargetAsync(RemoteInstallRun run, bool allowHttp, CancellationToken cancellationToken)
    {
        var host = run.Host;
        run.Note($"Looking for WinRM over HTTPS on {host} (port {WinRmTarget.HttpsPort})…");
        var probe = await connector.ProbeHttpsAsync(host, cancellationToken);
        if (probe is { Reachable: true, Certificate: { } certificate })
        {
            if (!probe.Trusted)
            {
                LogUntrustedCertificate(logger, host, probe.Problem ?? "not trusted", certificate.Sha256);
                if (await ConfirmAsync(run, certificate, probe.Problem, cancellationToken) is null)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    return (null, Fail(host, $"Nobody confirmed the certificate within {ConfirmTimeout.TotalMinutes:0} minutes, so SHIP didn't sign in. Start again when you're ready."));
                }

                LogCertificateConfirmed(logger, host, certificate.Sha256);
                run.Note("You confirmed the certificate.");
            }

            return (new WinRmTarget(host, UseHttps: true, certificate.Sha256), null);
        }

        var problem = probe.Problem ?? "no answer";
        if (!allowHttp)
        {
            return (null, Fail(host, $"WinRM over HTTPS isn't available on {host} ({problem}). Set up an HTTPS listener on the DC, " +
                                     "allow HTTP with encryption, or paste the command instead."));
        }

        LogUsingHttp(logger, host, problem);
        run.Note($"HTTPS isn't available ({problem}), so SHIP uses HTTP on port {WinRmTarget.HttpPort} with every message encrypted, as you allowed.");
        return (new WinRmTarget(host, UseHttps: false, CertificateSha256: null), null);
    }

    /// <summary>Shows the certificate on the page and waits for the admin, for <see cref="ConfirmTimeout"/> at most.</summary>
    private async Task<string?> ConfirmAsync(RemoteInstallRun run, ServerCertificate certificate, string? problem, CancellationToken cancellationToken)
    {
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var delay = Task.Delay(ConfirmTimeout, timeProvider, wait.Token);
        run.AskToConfirm(certificate, problem);
        var finished = await Task.WhenAny(run.Confirmation, delay);
        await wait.CancelAsync();
        return finished == run.Confirmation ? await run.Confirmation : null;
    }

    private Outcome Fail(string host, string reason, int? exitCode = null)
    {
        LogFailed(logger, host, reason);
        return new Outcome(RemoteInstallStage.Failed, reason, exitCode);
    }

    private sealed record Outcome(RemoteInstallStage Stage, string? Error, int? ExitCode);
    private static string Explain(WinRmException exception, string host) => exception.Failure switch
    {
        WinRmFailure.Unreachable => $"{exception.Message} Check the name, that WinRM is running on the DC, and that the firewall lets this server in.",
        WinRmFailure.SignInRefused => $"{exception.Message} Use a member of Domain Admins, typed as DOMAIN\\username or username@domain. " +
                                      "If the domain blocks NTLM, paste the command instead.",
        WinRmFailure.Fault => $"WinRM on {host} refused the request: {exception.Message}",
        _ => exception.Message,
    };

    /// <summary>
    /// The arguments for <c>powershell.exe</c> (Windows PowerShell 5.1, on every DC): the install command, with progress bars
    /// off and any failure reported on stderr with exit code 1. The script travels as base64 so cmd.exe and the command line
    /// parser leave it alone, and is decoded on the DC and run with <c>-Command</c>: with <c>-EncodedCommand</c> and its output
    /// redirected, Windows PowerShell writes warnings and host output to stderr as CLIXML instead of text.
    /// </summary>
    internal static string PowerShellArguments(string installCommand)
    {
        var script = "$ProgressPreference = 'SilentlyContinue'\n" +
                     "try {\n" + installCommand + "\n}\n" +
                     "catch {\n    [Console]::Error.WriteLine($_.Exception.Message)\n    exit 1\n}\n";
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        return "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command " +
               $"\"& ([scriptblock]::Create([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{encoded}'))))\"";
    }

    [GeneratedRegex(@"^SHIP1\.[A-Za-z0-9_-]+$", RegexOptions.CultureInvariant)]
    private static partial Regex TokenPattern();

    [LoggerMessage(EventId = 3301, Level = LogLevel.Information, Message = "Remote install of the broker started on {Host} as {Account}, from {Client}.")]
    private static partial void LogStarted(ILogger logger, string host, string account, string client);

    [LoggerMessage(EventId = 3302, Level = LogLevel.Information, Message = "Remote install on {Host} finished over {Transport}: the installer exited with 0.")]
    private static partial void LogFinished(ILogger logger, string host, string transport);

    [LoggerMessage(EventId = 3303, Level = LogLevel.Warning, Message = "Remote install on {Host} failed: {Reason}")]
    private static partial void LogFailed(ILogger logger, string host, string reason);

    [LoggerMessage(EventId = 3304, Level = LogLevel.Warning, Message = "The HTTPS certificate of {Host} isn't trusted ({Problem}); waiting for the admin to confirm SHA-256 {Sha256}.")]
    private static partial void LogUntrustedCertificate(ILogger logger, string host, string problem, string sha256);

    [LoggerMessage(EventId = 3305, Level = LogLevel.Information, Message = "The admin confirmed the HTTPS certificate of {Host} (SHA-256 {Sha256}).")]
    private static partial void LogCertificateConfirmed(ILogger logger, string host, string sha256);

    [LoggerMessage(EventId = 3306, Level = LogLevel.Warning, Message = "WinRM over HTTPS isn't available on {Host} ({Problem}); using HTTP with message encryption, as the admin allowed.")]
    private static partial void LogUsingHttp(ILogger logger, string host, string problem);

    [LoggerMessage(EventId = 3307, Level = LogLevel.Warning, Message = "Remote install refused for {Client}: {Reason}")]
    private static partial void LogRefused(ILogger logger, string client, string reason);

    [LoggerMessage(EventId = 3308, Level = LogLevel.Information, Message = "Remote install on {Host} was cancelled.")]
    private static partial void LogCancelled(ILogger logger, string host);

    [LoggerMessage(EventId = 3309, Level = LogLevel.Error, Message = "Remote install on {Host} failed with an unexpected error.")]
    private static partial void LogUnexpected(ILogger logger, Exception exception, string host);

    /// <summary>Turns the installer's output into lines: UTF-8 split across chunks, control characters, the token kept out.</summary>
    private sealed class InstallerOutput(RemoteInstallRun run, string token)
    {
        private const int MaxLineLength = 2000;
        private readonly Decoder _stdout = new UTF8Encoding(false).GetDecoder();
        private readonly Decoder _stderr = new UTF8Encoding(false).GetDecoder();
        private readonly StringBuilder _stdoutLine = new();
        private readonly StringBuilder _stderrLine = new();

        public void Add(OutputChunk chunk)
        {
            var decoder = chunk.IsError ? _stderr : _stdout;
            var line = chunk.IsError ? _stderrLine : _stdoutLine;
            var chars = new char[decoder.GetCharCount(chunk.Bytes, flush: false)];
            decoder.GetChars(chunk.Bytes, chars, flush: false);
            foreach (var c in chars)
            {
                if (c == '\n')
                {
                    Emit(line, chunk.IsError);
                }
                else if (c == '\t' || !char.IsControl(c))
                {
                    if (line.Length < MaxLineLength)
                    {
                        line.Append(c);
                    }
                }
            }
        }

        public void Flush()
        {
            Emit(_stdoutLine, isError: false);
            Emit(_stderrLine, isError: true);
        }

        private void Emit(StringBuilder line, bool isError)
        {
            var text = line.ToString().TrimEnd().Replace(token, "SHIP1.…", StringComparison.Ordinal);
            line.Clear();
            if (text.Length > 0)
            {
                run.Add(new RemoteInstallLine(text, isError, FromInstaller: true));
            }
        }
    }
}
