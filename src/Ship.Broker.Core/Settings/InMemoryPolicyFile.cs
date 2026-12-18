using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Primitives;

namespace Ship.Broker.Core.Settings;

/// <summary>A policy file in memory, for tests and the dev harness. <see cref="Edit"/> plays an admin editing it by hand.</summary>
public sealed class InMemoryPolicyFile(string? text = null) : IPolicyFile
{
    private readonly Lock _gate = new();
    private string? _text = text;
    private ConfigurationReloadToken _changed = new();

    public string? Read()
    {
        lock (_gate)
        {
            return _text;
        }
    }

    public void Write(string text)
    {
        lock (_gate)
        {
            _text = text;
        }
    }

    /// <summary>Replaces the text and signals the change, as the file watcher does on a DC.</summary>
    public void Edit(string? text)
    {
        ConfigurationReloadToken changed;
        lock (_gate)
        {
            _text = text;
            changed = _changed;
            _changed = new ConfigurationReloadToken();
        }

        changed.OnReload();
    }

    public IChangeToken Watch()
    {
        lock (_gate)
        {
            return _changed;
        }
    }
}
