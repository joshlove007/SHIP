// A renderer and a browser of the tests' own: the static renderer never runs OnAfterRender, where the lock starts listening.
#pragma warning disable BL0006, BL0016
using System.Reflection;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.RenderTree;
using Microsoft.AspNetCore.Components.Rendering;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.JSInterop;
using MudBlazor;
using Ship.Channel;
using Ship.Portal.Components.Common;

namespace Ship.Tests;

/// <summary>The "Discard your changes?" guard of every form with a save bar, driven through the router's own navigation locks.</summary>
public class UnsavedChangesGuardTests
{
    private const string Here = "http://localhost/admin/users/1?tab=account";

    [Theory]
    [InlineData(false, "/admin/groups", null, true, 0)]
    [InlineData(true, "/admin/groups", false, false, 1)]
    [InlineData(true, "/admin/groups", null, false, 1)]
    [InlineData(true, "/admin/groups", true, true, 1)]
    [InlineData(true, "/admin/users/1?tab=groups", false, false, 1)]
    [InlineData(true, "/admin/users/1", false, false, 1)]
    [InlineData(true, "/admin/users/1?tab=account#logon", false, true, 0)]
    [InlineData(true, "/signin?error=" + BrokerErrorCodes.InvalidSession, false, true, 0)]
    public async Task Leaving_a_form_with_changes_asks_first(bool dirty, string target, bool? answer, bool leaves, int questions)
    {
        await using var page = await Page.RenderAsync(answer, new Form(dirty));

        await page.GoAsync(target);

        Assert.Equal(leaves ? "http://localhost" + target : Here, page.Navigation.Uri);
        Assert.Equal(questions, page.Questions);
        Assert.Equal(dirty && answer == true ? 1 : 0, page.Discarded);
    }

    [Fact]
    public async Task Leaving_waits_while_a_save_is_on_its_way()
    {
        await using var page = await Page.RenderAsync(true, new Form(Dirty: true, Saving: true));

        await page.GoAsync("/admin/groups");

        Assert.Equal(Here, page.Navigation.Uri);
        Assert.Equal(0, page.Questions);
    }

    private const string SignInAgain = "/signin?error=" + AdminErrorCodes.ReauthenticationRequired + "&returnUrl=%2Fsettings";

    // The redirect SHIP makes after "Confirm it's you" never asks; a clicked link asks only where nothing can be kept.
    [Theory]
    [InlineData(false, false, false, true, 0, 0)]
    [InlineData(false, true, false, true, 0, 0)]
    [InlineData(true, false, false, true, 0, 1)]
    [InlineData(true, false, true, true, 0, 1)]
    [InlineData(false, false, true, false, 1, 0)]
    [InlineData(true, true, false, true, 0, 1)]
    public async Task Signing_in_again_keeps_the_draft_where_it_can(bool keeps, bool saving, bool clicked, bool leaves, int questions, int kept)
    {
        await using var page = await Page.RenderAsync(false, new Form(Dirty: true, saving, keeps));

        await page.GoAsync(SignInAgain, clicked);

        Assert.Equal(leaves ? "http://localhost" + SignInAgain : Here, page.Navigation.Uri);
        Assert.Equal(questions, page.Questions);
        Assert.Equal(kept, page.Kept);
    }

    // The click that started it finishes while the browser is still being asked to stop prompting, and re-renders the form.
    [Theory]
    [InlineData(SignInAgain)]
    [InlineData("/admin/groups")]
    public async Task A_re_render_while_leaving_does_not_bring_back_the_browsers_prompt(string target)
    {
        await using var page = await Page.RenderAsync(true, new Form(Dirty: true));
        Assert.True(page.Browser.Prompts);
        var drawn = page.HoldRenders();

        await page.GoAsync(target);
        await page.RenderAgainAsync();

        // The browser hasn't drawn yet, so it may still prompt: leaving has to wait for it.
        Assert.Equal(Here, page.Navigation.Uri);
        await page.RunAsync(() => drawn.SetResult());
        await page.ArrivedAsync();
        Assert.Equal("http://localhost" + target, page.Navigation.Uri);
        Assert.False(page.Navigation.PromptedOnLeaving);
    }

    [Fact]
    public async Task A_form_still_on_screen_after_the_navigation_prompts_again()
    {
        await using var page = await Page.RenderAsync(true, new Form(Dirty: true));

        await page.GoAsync("/admin/groups");
        await page.RunAsync(page.Navigation.Arrive);

        Assert.True(page.Browser.Prompts);
    }

    [Theory]
    [InlineData(false, 0)]
    [InlineData(true, 2)]
    public async Task Two_forms_with_changes_share_one_question(bool discard, int discarded)
    {
        await using var page = await Page.RenderAsync(discard, new Form(true), new Form(true));

        await page.GoAsync("/admin/groups");

        Assert.Equal(1, page.Questions);
        Assert.Equal(discarded, page.Discarded);
    }

    private sealed record Form(bool Dirty, bool Saving = false, bool Keeps = false);

    private sealed class Page : IAsyncDisposable
    {
        private readonly ServiceProvider _services;
        private readonly TestRenderer _renderer;

        private readonly Form[] _forms;

        private Page(ServiceProvider services, TestRenderer renderer, Form[] forms) => (_services, _renderer, _forms) = (services, renderer, forms);

        public TestNavigation Navigation => (TestNavigation)_services.GetRequiredService<NavigationManager>();

        public NoBrowser Browser => (NoBrowser)_services.GetRequiredService<IJSRuntime>();

        // As the click handler's end does: the form renders again with its save finished (or just started).
        public Task RenderAgainAsync() => _renderer.Dispatcher.InvokeAsync(() =>
        {
            for (var i = 0; i < _forms.Length; i++)
            {
                _forms[i] = _forms[i] with { Saving = !_forms[i].Saving };
            }

            _renderer.RenderAgain();
        });

        public Task RunAsync(Action action) => _renderer.Dispatcher.InvokeAsync(action);

        /// <summary>Keeps renders unacknowledged by the browser until the returned source is completed.</summary>
        public TaskCompletionSource HoldRenders() => _renderer.Held = new TaskCompletionSource();

        public Task ArrivedAsync() => Navigation.Left;

        public int Questions { get; private set; }

        public int Discarded { get; private set; }

        public int Kept { get; private set; }

        public static async Task<Page> RenderAsync(bool? answer, params Form[] forms)
        {
            Page? page = null;
            var dialogs = DispatchProxy.Create<IDialogService, Answering>();
            ((Answering)dialogs).Answer = () =>
            {
                page!.Questions++;
                return Task.FromResult(answer);
            };
            var services = new ServiceCollection()
                .AddSingleton<NavigationManager, TestNavigation>()
                .AddSingleton<IJSRuntime, NoBrowser>()
                .AddSingleton<Microsoft.AspNetCore.Components.Routing.INavigationInterception, NoBrowser>()
                .AddSingleton(dialogs)
                .AddSingleton(DispatchProxy.Create<ISnackbar, Answering>())
                .BuildServiceProvider();
            var renderer = new TestRenderer(services);
            page = new Page(services, renderer, forms);
            page.Navigation.Browser = page.Browser;
            await renderer.Dispatcher.InvokeAsync(() => renderer.RenderAsync(builder =>
            {
                foreach (var form in forms)
                {
                    builder.OpenComponent<UnsavedChangesGuard>(0);
                    builder.AddComponentParameter(1, nameof(UnsavedChangesGuard.Dirty), form.Dirty);
                    builder.AddComponentParameter(2, nameof(UnsavedChangesGuard.Saving), form.Saving);
                    builder.AddComponentParameter(3, nameof(UnsavedChangesGuard.OnDiscard), EventCallback.Factory.Create(page, () => { page.Discarded++; }));
                    if (form.Keeps)
                    {
                        builder.AddComponentParameter(4, nameof(UnsavedChangesGuard.KeepDraft), EventCallback.Factory.Create(page, () => { page.Kept++; }));
                    }

                    builder.CloseComponent();
                }
            }));
            return page;
        }

        public Task GoAsync(string target, bool clicked = false) => _renderer.Dispatcher.InvokeAsync(() =>
        {
            Navigation.Clicked = clicked;
            Navigation.NavigateTo(target);
        });

        public async ValueTask DisposeAsync()
        {
            await _renderer.DisposeAsync();
            await _services.DisposeAsync();
        }
    }

    private sealed class TestNavigation : NavigationManager
    {
        public TestNavigation() => Initialize("http://localhost/", Here);

        public bool Clicked { get; set; }

        public NoBrowser? Browser { get; set; }

        /// <summary>Whether the browser's prompt was still on when the navigation went ahead.</summary>
        public bool PromptedOnLeaving { get; private set; }

        public Task Left { get; private set; } = Task.CompletedTask;

        /// <summary>The router's "the address changed", which a full page load never reports.</summary>
        public void Arrive() => NotifyLocationChanged(false);

        protected override void SetNavigationLockState(bool value)
        {
        }

        protected override void NavigateToCore(string uri, NavigationOptions options) => Left = LeaveAsync(ToAbsoluteUri(uri).ToString());

        private async Task LeaveAsync(string target)
        {
            if (await NotifyLocationChangingAsync(target, null, isNavigationIntercepted: Clicked))
            {
                PromptedOnLeaving = Browser!.Prompts;
                Uri = target;
            }
        }
    }

    private sealed class NoBrowser : IJSRuntime, Microsoft.AspNetCore.Components.Routing.INavigationInterception
    {
        /// <summary>Whether the browser's own "Leave site?" prompt is on.</summary>
        public bool Prompts { get; private set; }

        public ValueTask<TValue> InvokeAsync<TValue>(string identifier, object?[]? args)
        {
            if (identifier.EndsWith("NavigationPrompt", StringComparison.Ordinal))
            {
                Prompts = identifier.EndsWith("enableNavigationPrompt", StringComparison.Ordinal);
            }

            return ValueTask.FromResult<TValue>(default!);
        }

        public ValueTask<TValue> InvokeAsync<TValue>(string identifier, CancellationToken cancellationToken, object?[]? args) => InvokeAsync<TValue>(identifier, args);

        public Task EnableNavigationInterceptionAsync() => Task.CompletedTask;
    }

    public class Answering : DispatchProxy
    {
        public Func<Task<bool?>>? Answer { get; set; }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) =>
            targetMethod?.ReturnType == typeof(Task<bool?>) ? Answer!() : null;
    }

    private sealed class TestRenderer(IServiceProvider services) : Renderer(services, NullLoggerFactory.Instance)
    {
        public override Dispatcher Dispatcher { get; } = Dispatcher.CreateDefault();

        private Root? _root;

        public Task RenderAsync(RenderFragment content) =>
            RenderRootComponentAsync(AssignRootComponentId(_root = new Root(content)));

        public void RenderAgain() => _root!.RenderAgain();

        protected override void HandleException(Exception exception) => throw exception;

        public TaskCompletionSource? Held { get; set; }

        protected override Task UpdateDisplayAsync(in RenderBatch renderBatch) => Held?.Task ?? Task.CompletedTask;

        private sealed class Root(RenderFragment content) : IComponent
        {
            private RenderHandle _handle;

            public void Attach(RenderHandle renderHandle)
            {
                _handle = renderHandle;
                RenderAgain();
            }

            public void RenderAgain() => _handle.Render(content);

            public Task SetParametersAsync(ParameterView parameters) => Task.CompletedTask;
        }
    }
}
