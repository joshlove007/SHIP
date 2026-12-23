using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Forms;
using Microsoft.JSInterop;
using MudBlazor;
using Ship.Portal.Components.Common;

namespace Ship.Portal.Components.Admin;

/// <summary>
/// Starts an admin download (<see cref="Hosting.PostedDownloads"/>) from a live page without leaving it: <c>ship.download</c>
/// posts with the antiforgery token and saves the file, so an error (signed out, broker down, a link that expired) shows as
/// a message instead of replacing the page and ending its connection.
/// </summary>
internal static class Downloads
{
    private static readonly TimeSpan DownloadTimeout = TimeSpan.FromMinutes(30);

    public static async Task StartAsync(IJSRuntime browser, AntiforgeryStateProvider antiforgery, ISnackbar snackbar, NavigationManager navigation, string url)
    {
        if (antiforgery.GetAntiforgeryToken() is not { } token)
        {
            snackbar.Add(ShipText.PageExpired, Severity.Error);
            return;
        }

        Result result;
        try
        {
            // The whole file arrives before the call returns, so a large export may take longer than interop's default minute.
            result = await browser.InvokeAsync<Result>("ship.download", DownloadTimeout, url, token.FormFieldName, token.Value);
        }
        catch (JSDisconnectedException)
        {
            return;
        }
        catch (Exception ex) when (ex is JSException or OperationCanceledException)
        {
            snackbar.Add("The download couldn't be finished. Try again.", Severity.Error);
            return;
        }

        if (result.Ok)
        {
            return;
        }

        if (result.Status == StatusCodes.Status401Unauthorized)
        {
            // Signed out meanwhile: loading the page again goes to sign-in.
            navigation.NavigateTo(navigation.Uri, forceLoad: true);
            return;
        }

        snackbar.Add(result.Message ?? ShipText.SomethingWentWrong, Severity.Error);
    }

    private sealed record Result(bool Ok, int Status, string? Message);
}
