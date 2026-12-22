using System.Buffers.Text;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Server.Circuits;

namespace Ship.Portal.Auth;

/// <summary>
/// How an open page (one Blazor circuit) goes to sign-in once its session has ended. The page whose own Sign out button
/// ended it isn't sent anywhere: the sign-out form post already answers with the plain sign-in page, and a second
/// navigation would race the browser leaving the page and land on "Your session has ended" instead. A page whose browser
/// isn't connected (closed, asleep, on its way to another page) is sent when it comes back, rather than with a navigation
/// nothing can receive, which only times out and fills the log.
/// </summary>
internal sealed class SignInRedirect(NavigationManager navigation)
{
    /// <summary>The sign-out forms' field holding <see cref="PageId"/>.</summary>
    public const string FormField = "page";

    private volatile bool _signedOutHere;

    // Both only used on the circuit's dispatcher.
    private bool _away;
    private string? _pending;

    /// <summary>A random name for this page, sent with its sign-out forms so the sign-out can tell which page it came from.</summary>
    public string PageId { get; } = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));

    /// <summary>This page's session was ended with this page's own Sign out button.</summary>
    public bool SignedOutHere => _signedOutHere;

    internal void MarkSignedOutHere() => _signedOutHere = true;

    /// <summary>
    /// Sends the page to <paramref name="target"/> (a sign-in page), unless it signed itself out. A page whose browser is
    /// away goes there once it's back.
    /// </summary>
    public void Go(string target)
    {
        if (_signedOutHere)
        {
            return;
        }

        if (_away)
        {
            _pending = target;
            return;
        }

        navigation.NavigateTo(target, forceLoad: true);
    }

    internal void ConnectionDown() => _away = true;

    internal void ConnectionUp()
    {
        _away = false;
        if (_pending is not { } target)
        {
            return;
        }

        _pending = null;
        if (!_signedOutHere)
        {
            navigation.NavigateTo(target, forceLoad: true);
        }
    }
}

/// <summary>Tells the page's <see cref="SignInRedirect"/> when its browser goes away and comes back.</summary>
internal sealed class SignInRedirectCircuitHandler(SignInRedirect redirect) : CircuitHandler
{
    public override Task OnConnectionDownAsync(Circuit circuit, CancellationToken cancellationToken)
    {
        redirect.ConnectionDown();
        return Task.CompletedTask;
    }

    public override Task OnConnectionUpAsync(Circuit circuit, CancellationToken cancellationToken)
    {
        redirect.ConnectionUp();
        return Task.CompletedTask;
    }
}
