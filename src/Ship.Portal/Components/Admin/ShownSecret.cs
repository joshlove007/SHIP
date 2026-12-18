namespace Ship.Portal.Components.Admin;

/// <summary>
/// A revealed secret, held only while it's on screen: <see cref="Show"/> starts a timer that drops it after
/// <see cref="SecretField.ShownFor"/>, and <see cref="Hide"/> or disposing drops it at once. Never stored anywhere else.
/// </summary>
/// <param name="invoke">The component's InvokeAsync, so the timer updates it on its own thread.</param>
internal sealed class ShownSecret<T>(TimeProvider time, Func<Action, Task> invoke) : IDisposable
    where T : class
{
    private ITimer? _timer;

    public T? Value { get; private set; }

    /// <summary>Shows <paramref name="value"/> until the timer drops it; <paramref name="hidden"/> runs (on the component) when it does.</summary>
    public void Show(T value, Action hidden)
    {
        Hide();
        Value = value;
        _timer = time.CreateTimer(_ => _ = invoke(() =>
        {
            if (ReferenceEquals(Value, value))
            {
                Hide();
                hidden();
            }
        }), null, SecretField.ShownFor, Timeout.InfiniteTimeSpan);
    }

    public void Hide()
    {
        _timer?.Dispose();
        _timer = null;
        Value = null;
    }

    public void Dispose() => Hide();
}
