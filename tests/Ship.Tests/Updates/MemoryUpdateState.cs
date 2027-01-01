using Ship.Broker.Core.Updates;

namespace Ship.Tests.Updates;

/// <summary>update.json in memory, with every state written kept in order.</summary>
internal sealed class MemoryUpdateState : IUpdateStateStore
{
    public List<UpdateState> Written { get; } = [];

    public UpdateState? Current { get; set; }

    public UpdateState? Read() => Current;

    public void Write(UpdateState state)
    {
        Current = state;
        Written.Add(state);
    }
}

/// <summary>An installer that stages into a temp folder and records the hand-off instead of starting an updater.</summary>
internal sealed class FakeInstaller(string root) : IUpdateInstaller
{
    public string FileName => "ship-broker.exe";

    public string RunningVersion { get; set; } = "1.5.3+0123abc";

    public string? Problem { get; set; }

    public string? StagingProblem { get; set; }

    public StagedRelease? HandedOff { get; private set; }

    public int CleanUps { get; private set; }

    public string Staging => Path.Combine(root, "staging");

    public string? Unavailable() => Problem;

    public string PrepareStaging()
    {
        if (StagingProblem is { } problem)
        {
            throw new UpdateRefusedException(problem);
        }

        DiscardStaging();
        Directory.CreateDirectory(Staging);
        return Staging;
    }

    public void DiscardStaging()
    {
        if (Directory.Exists(Staging))
        {
            Directory.Delete(Staging, recursive: true);
        }
    }

    public Task HandOffAsync(StagedRelease staged, CancellationToken cancellationToken)
    {
        HandedOff = staged;
        return Task.CompletedTask;
    }

    public void CleanUp() => CleanUps++;
}
