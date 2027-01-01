using System.Net;

namespace Ship.Tests.Updates;

/// <summary>Answers release downloads from a dictionary of addresses, and records what was asked for.</summary>
internal sealed class FakeGitHub : HttpMessageHandler
{
    public Dictionary<string, Func<HttpResponseMessage>> Routes { get; } = new(StringComparer.Ordinal);

    public List<Uri> Requested { get; } = [];

    private TaskCompletionSource? _held;

    /// <summary>Every request waits until <see cref="Release"/>, so a test can see a download while it's still going.</summary>
    public void Hold() => _held = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

    public void Release() => _held?.TrySetResult();

    public void File(string url, byte[] content) => Routes[url] = () => new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(content) };

    public void Redirect(string url, string location, HttpStatusCode status = HttpStatusCode.Found) =>
        Routes[url] = () => new HttpResponseMessage(status) { Headers = { Location = new Uri(location, UriKind.RelativeOrAbsolute) } };

    /// <summary>Serves a release's file the way GitHub does: a redirect to its storage host.</summary>
    public void ReleaseFile(string version, string name, byte[] content)
    {
        var storage = $"https://release-assets.githubusercontent.com/github-production-release-asset/1/{version}/{name}?sig=x";
        Redirect($"https://github.com/joshlove007/SHIP/releases/download/v{version}/{name}", storage);
        File(storage, content);
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (_held is { } held)
        {
            await held.Task.WaitAsync(cancellationToken);
        }

        Requested.Add(request.RequestUri!);
        var response = Routes.TryGetValue(request.RequestUri!.AbsoluteUri, out var route) ? route() : new HttpResponseMessage(HttpStatusCode.NotFound);
        response.RequestMessage = request;
        return response;
    }
}
