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

    [Fact]
    public async Task A_save_that_needs_a_fresh_sign_in_still_gets_there()
    {
        await using var page = await Page.RenderAsync(false, new Form(Dirty: true, Saving: true));

        await page.GoAsync("/signin?error=reauth&returnUrl=%2Fsettings");

        Assert.EndsWith("/signin?error=reauth&returnUrl=%2Fsettings", page.Navigation.Uri, StringComparison.Ordinal);
        Assert.Equal(0, page.Questions);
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

    private sealed record Form(bool Dirty, bool Saving = false);

    private sealed class Page : IAsyncDisposable
    {
        private readonly ServiceProvider _services;
        private readonly TestRenderer _renderer;

        private Page(ServiceProvider services, TestRenderer renderer) => (_services, _renderer) = (services, renderer);

        public TestNavigation Navigation => (TestNavigation)_services.GetRequiredService<NavigationManager>();

        public int Questions { get; private set; }

        public int Discarded { get; private set; }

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
            page = new Page(services, renderer);
            await renderer.Dispatcher.InvokeAsync(() => renderer.RenderAsync(builder =>
            {
                foreach (var form in forms)
                {
                    builder.OpenComponent<UnsavedChangesGuard>(0);
                    builder.AddComponentParameter(1, nameof(UnsavedChangesGuard.Dirty), form.Dirty);
                    builder.AddComponentParameter(2, nameof(UnsavedChangesGuard.Saving), form.Saving);
                    builder.AddComponentParameter(3, nameof(UnsavedChangesGuard.OnDiscard), EventCallback.Factory.Create(page, () => { page.Discarded++; }));
                    builder.CloseComponent();
                }
            }));
            return page;
        }

        public Task GoAsync(string target) => _renderer.Dispatcher.InvokeAsync(() => Navigation.NavigateTo(target));

        public async ValueTask DisposeAsync()
        {
            await _renderer.DisposeAsync();
            await _services.DisposeAsync();
        }
    }

    private sealed class TestNavigation : NavigationManager
    {
        public TestNavigation() => Initialize("http://localhost/", Here);

        protected override void SetNavigationLockState(bool value)
        {
        }

        protected override void NavigateToCore(string uri, NavigationOptions options) => _ = LeaveAsync(ToAbsoluteUri(uri).ToString());

        private async Task LeaveAsync(string target)
        {
            if (await NotifyLocationChangingAsync(target, null, isNavigationIntercepted: false))
            {
                Uri = target;
            }
        }
    }

    private sealed class NoBrowser : IJSRuntime, Microsoft.AspNetCore.Components.Routing.INavigationInterception
    {
        public ValueTask<TValue> InvokeAsync<TValue>(string identifier, object?[]? args) => ValueTask.FromResult<TValue>(default!);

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

        public Task RenderAsync(RenderFragment content) =>
            RenderRootComponentAsync(AssignRootComponentId(new Root(content)));

        protected override void HandleException(Exception exception) => throw exception;

        protected override Task UpdateDisplayAsync(in RenderBatch renderBatch) => Task.CompletedTask;

        private sealed class Root(RenderFragment content) : IComponent
        {
            public void Attach(RenderHandle renderHandle) => renderHandle.Render(content);

            public Task SetParametersAsync(ParameterView parameters) => Task.CompletedTask;
        }
    }
}
