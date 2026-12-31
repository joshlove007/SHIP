using System.Diagnostics;
using System.Net.Sockets;
using System.Reflection;
using System.ServiceProcess;
using Ship.Broker.Core.Updates;

namespace Ship.Broker;

/// <summary>
/// Where an update lives on a domain controller, next to the install folder and locked like it:
/// <c>SHIP Broker</c> (running), <c>.update</c> (the checked release), <c>.updater</c> (a copy of the running exe that does the
/// swap, so it outlives the service), <c>.previous</c> (for rolling back) and <c>.failed</c> (a new version that didn't work).
/// </summary>
internal static class WindowsUpdateFolders
{
    public const string ServiceName = "SHIP Broker";
    public const string TaskName = "SHIP Broker update";
    public const string FileName = "ship-broker.exe";

    public static string Install { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SHIP Broker");

    public static string Update => Install + ".update";

    public static string Updater => Install + ".updater";

    public static string Previous => Install + ".previous";

    public static string Failed => Install + ".failed";

    public static string StateFile => Path.Combine(BrokerDataDirectory.Path, "update.json");

    public static string ConnectedFile => Path.Combine(BrokerDataDirectory.Path, "connected.json");

    public static string RunningVersion =>
        typeof(WindowsUpdateFolders).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";

    /// <summary>Runs schtasks.exe from System32 (never from the PATH) and returns its exit code.</summary>
    public static int Schtasks(params string[] arguments)
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "schtasks.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using var process = Process.Start(start) ?? throw new InvalidOperationException("schtasks.exe didn't start.");
        process.StandardOutput.ReadToEnd();
        process.StandardError.ReadToEnd();
        if (!process.WaitForExit(TimeSpan.FromSeconds(30)))
        {
            process.Kill();
            throw new System.TimeoutException("schtasks.exe didn't finish.");
        }

        return process.ExitCode;
    }
}

/// <summary>The service's side on Windows: stage into <c>SHIP Broker.update</c> and start the updater as a one-off scheduled task.</summary>
internal sealed class WindowsUpdateInstaller : IUpdateInstaller
{
    public string FileName => WindowsUpdateFolders.FileName;

    public string RunningVersion => WindowsUpdateFolders.RunningVersion;

    public string? Unavailable()
    {
        var running = Path.GetDirectoryName(Environment.ProcessPath);
        return string.Equals(running, WindowsUpdateFolders.Install, StringComparison.OrdinalIgnoreCase)
            ? null
            : $"this broker doesn't run from {WindowsUpdateFolders.Install}, where install-broker.ps1 puts it";
    }

    public string PrepareStaging()
    {
        foreach (var folder in new[] { WindowsUpdateFolders.Install, WindowsUpdateFolders.Update, WindowsUpdateFolders.Updater, WindowsUpdateFolders.Previous, WindowsUpdateFolders.Failed })
        {
            if (WindowsFolderTrust.UntrustedReason(folder) is { } reason)
            {
                throw new UpdateRefusedException($"{reason}. Look at it, delete it, and try again");
            }
        }

        try
        {
            WindowsFolderTrust.DeleteTrusted(WindowsUpdateFolders.Update);
            WindowsFolderTrust.CreateLocked(WindowsUpdateFolders.Update);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new UpdateRefusedException($"the staging folder couldn't be prepared ({ex.Message})", ex);
        }

        return WindowsUpdateFolders.Update;
    }

    public void DiscardStaging() => WindowsFolderTrust.DeleteTrusted(WindowsUpdateFolders.Update);

    public Task HandOffAsync(StagedRelease staged, CancellationToken cancellationToken)
    {
        // The updater is the exe that runs now (the old version), copied out of the folder it's about to rename.
        WindowsFolderTrust.DeleteTrusted(WindowsUpdateFolders.Updater);
        WindowsFolderTrust.CreateLocked(WindowsUpdateFolders.Updater);
        var updater = Path.Combine(WindowsUpdateFolders.Updater, WindowsUpdateFolders.FileName);
        File.Copy(Environment.ProcessPath!, updater);

        // A task, not a child process: it outlives the service it stops, and its startup trigger carries it across a reboot.
        if (WindowsUpdateFolders.Schtasks("/Create", "/TN", WindowsUpdateFolders.TaskName, "/TR", $"\"{updater}\" apply-update",
                "/SC", "ONSTART", "/RU", "SYSTEM", "/RL", "HIGHEST", "/F") != 0 ||
            WindowsUpdateFolders.Schtasks("/Run", "/TN", WindowsUpdateFolders.TaskName) != 0)
        {
            WindowsUpdateFolders.Schtasks("/Delete", "/TN", WindowsUpdateFolders.TaskName, "/F");
            throw new UpdateRefusedException("the updater's scheduled task couldn't be started");
        }

        return Task.CompletedTask;
    }

    public void CleanUp()
    {
        if (Directory.Exists(WindowsUpdateFolders.Updater))
        {
            WindowsUpdateFolders.Schtasks("/Delete", "/TN", WindowsUpdateFolders.TaskName, "/F");
            WindowsFolderTrust.DeleteTrusted(WindowsUpdateFolders.Updater);
        }
    }
}

/// <summary>The updater's side on Windows: the folders, the service, and the portal's address from broker.json.</summary>
internal sealed class WindowsSwapHost : IUpdateSwapHost
{
    public string Current => WindowsUpdateFolders.Install;

    public string Staged => WindowsUpdateFolders.Update;

    public string Previous => WindowsUpdateFolders.Previous;

    public string Failed => WindowsUpdateFolders.Failed;

    public string StagedFolder => WindowsUpdateFolders.Update;

    public string FileName => WindowsUpdateFolders.FileName;

    public bool Exists(string path) => Directory.Exists(path);

    public string? UntrustedReason(string path) => WindowsFolderTrust.UntrustedReason(path);

    public void Rename(string source, string destination) => WindowsFolderTrust.RenameWithRetry(source, destination);

    public void Delete(string path) => WindowsFolderTrust.DeleteTrusted(path);

    public async Task StopServiceAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var service = new ServiceController(WindowsUpdateFolders.ServiceName);
        if (service.Status is ServiceControllerStatus.Stopped)
        {
            return;
        }

        if (service.Status is not ServiceControllerStatus.StopPending)
        {
            service.Stop();
        }

        await WaitAsync(service, ServiceControllerStatus.Stopped, timeout, cancellationToken);
    }

    // ServiceController throws its own TimeoutException, which isn't System.TimeoutException; the updater expects the latter.
    private static async Task WaitAsync(ServiceController service, ServiceControllerStatus status, TimeSpan timeout, CancellationToken cancellationToken)
    {
        try
        {
            await Task.Run(() => service.WaitForStatus(status, timeout), cancellationToken);
        }
        catch (System.ServiceProcess.TimeoutException ex)
        {
            throw new System.TimeoutException($"The {WindowsUpdateFolders.ServiceName} service didn't reach {status} in time.", ex);
        }
    }

    public async Task StartServiceAsync(CancellationToken cancellationToken)
    {
        using var service = new ServiceController(WindowsUpdateFolders.ServiceName);
        if (service.Status is ServiceControllerStatus.Running or ServiceControllerStatus.StartPending)
        {
            return;
        }

        if (service.Status is ServiceControllerStatus.StopPending)
        {
            await WaitAsync(service, ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(60), cancellationToken);
        }

        service.Start();
    }

    public async Task<bool> PortalAnswersAsync(CancellationToken cancellationToken)
    {
        // Only whether the portal's host takes a connection at all: enough to tell "the portal is down" from "the new broker
        // doesn't connect". The broker's own certificate isn't used, so the portal never sees a second broker.
        if (BrokerSettings.Load(BrokerSettings.DefaultPath) is not { } settings)
        {
            return false;
        }

        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            using var client = new TcpClient();
            await client.ConnectAsync(settings.ChannelUrl.Host, settings.ChannelUrl.Port, timeout.Token);
            return true;
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException && !cancellationToken.IsCancellationRequested)
        {
            return false;
        }
    }

    public Task DelayAsync(TimeSpan delay, CancellationToken cancellationToken) => Task.Delay(delay, cancellationToken);

    public void Unregister() => WindowsUpdateFolders.Schtasks("/Delete", "/TN", WindowsUpdateFolders.TaskName, "/F");
}
