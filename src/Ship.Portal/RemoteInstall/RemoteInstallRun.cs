namespace Ship.Portal.RemoteInstall;

internal enum RemoteInstallStage
{
    /// <summary>Looking at the DC's HTTPS listener.</summary>
    Checking,

    /// <summary>Waiting for the admin to confirm an HTTPS certificate this portal doesn't trust.</summary>
    ConfirmCertificate,

    /// <summary>Signed in (or signing in) and running the installer.</summary>
    Installing,

    Succeeded,
    Failed,
    Cancelled,
}

/// <summary>A line on the setup page: SHIP's own step, or what the installer printed on the DC.</summary>
/// <param name="FromInstaller">False for SHIP's own steps, true for the installer's output.</param>
internal sealed record RemoteInstallLine(string Text, bool IsError, bool FromInstaller);

/// <summary>
/// One remote install, as the setup page sees it. The <see cref="RemoteInstaller"/> drives it; the page reads it, and only
/// confirms a certificate or cancels.
/// </summary>
internal sealed class RemoteInstallRun
{
    public const int MaxLines = 2000;

    private readonly Lock _gate = new();
    private readonly List<RemoteInstallLine> _lines = [];
    private readonly TaskCompletionSource<string?> _confirmation = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _finished = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly CancellationTokenSource _cancel;
    private RemoteInstallStage _stage = RemoteInstallStage.Checking;
    private bool _truncated;

    /// <param name="cancel">Owned by the <see cref="RemoteInstaller"/>, which disposes it once the run has finished.</param>
    public RemoteInstallRun(string host, string account, DateTimeOffset startedAt, CancellationTokenSource cancel)
    {
        _cancel = cancel;
        Cancellation = cancel.Token;
        Host = host;
        Account = account;
        StartedAt = startedAt;
    }

    public string Host { get; }

    /// <summary>The account it signs in with, as typed (never the password).</summary>
    public string Account { get; }

    public DateTimeOffset StartedAt { get; }

    public RemoteInstallStage Stage
    {
        get
        {
            lock (_gate)
            {
                return _stage;
            }
        }
    }

    public bool IsFinished => Stage is RemoteInstallStage.Succeeded or RemoteInstallStage.Failed or RemoteInstallStage.Cancelled;

    /// <summary>True once SHIP chose HTTP with message encryption because HTTPS wasn't there.</summary>
    public bool UsesHttp { get; private set; }

    /// <summary>While <see cref="RemoteInstallStage.ConfirmCertificate"/>: the certificate to check, and why it isn't trusted.</summary>
    public ServerCertificate? Certificate { get; private set; }

    public string? CertificateProblem { get; private set; }

    /// <summary>Why it failed, in words for the admin.</summary>
    public string? Error { get; private set; }

    public int? ExitCode { get; private set; }

    /// <summary>Raised on the installer's thread whenever anything above changes.</summary>
    public event Action? Changed;

    public IReadOnlyList<RemoteInstallLine> Lines
    {
        get
        {
            lock (_gate)
            {
                return _truncated ? [.. _lines, new RemoteInstallLine("(Later output isn't shown.)", false, false)] : [.. _lines];
            }
        }
    }

    internal CancellationToken Cancellation { get; }

    internal Task<string?> Confirmation => _confirmation.Task;

    internal void DisposeCancellation() => _cancel.Dispose();

    /// <summary>Accepts the certificate the page showed. Ignored unless it is exactly the one waiting for confirmation.</summary>
    public bool ConfirmCertificate(string sha256)
    {
        lock (_gate)
        {
            if (_stage != RemoteInstallStage.ConfirmCertificate || Certificate is null ||
                !string.Equals(Certificate.Sha256, sha256, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return _confirmation.TrySetResult(sha256);
    }

    public void Cancel()
    {
        if (IsFinished)
        {
            return;
        }

        _confirmation.TrySetResult(null);
        try
        {
            _cancel.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // It finished in the meantime.
        }
    }

    internal void Note(string text) => Add(new RemoteInstallLine(text, false, false));

    internal void Add(RemoteInstallLine line)
    {
        lock (_gate)
        {
            if (_lines.Count < MaxLines)
            {
                _lines.Add(line);
            }
            else
            {
                _truncated = true;
            }
        }

        Changed?.Invoke();
    }

    internal void AskToConfirm(ServerCertificate certificate, string? problem) => Update(() =>
    {
        Certificate = certificate;
        CertificateProblem = problem;
        _stage = RemoteInstallStage.ConfirmCertificate;
    });

    internal void Installing(bool usesHttp) => Update(() =>
    {
        UsesHttp = usesHttp;
        _stage = RemoteInstallStage.Installing;
    });

    internal void Finish(RemoteInstallStage stage, string? error = null, int? exitCode = null)
    {
        Update(() =>
        {
            _stage = stage;
            Error = error;
            ExitCode = exitCode;
            Certificate = null;
        });
        _finished.TrySetResult();
    }

    /// <summary>Completes when the run has finished, however it ended.</summary>
    internal Task Finished => _finished.Task;

    private void Update(Action change)
    {
        lock (_gate)
        {
            change();
        }

        Changed?.Invoke();
    }
}
