using Aade.Authorization.Testing;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Invoice.Tests;

[Trait("Category", "Unit")]
public sealed class RegistrationTests
{
    [Theory]
    [InlineData(ServiceLifetime.Singleton, false, 1)]
    [InlineData(ServiceLifetime.Singleton, true, 1)]
    [InlineData(ServiceLifetime.Scoped, false, 2)]
    [InlineData(ServiceLifetime.Scoped, true, 2)]
    [InlineData(ServiceLifetime.Transient, false, 4)]
    [InlineData(ServiceLifetime.Transient, true, 4)]
    public async Task Recorder_preserves_handler_lifetime_and_disposal(ServiceLifetime lifetime, bool factory, int expectedInstances)
    {
        IServiceCollection services = new ServiceCollection();
        var log = new HandlerLog();
        services.AddSingleton(log);
        services.AddAuthorization();
        var contract = typeof(IAuthorizationMiddlewareResultHandler);
        services.Add(factory
            ? ServiceDescriptor.Describe(contract, sp => new TrackedHandler(sp.GetRequiredService<HandlerLog>()), lifetime)
            : ServiceDescriptor.Describe(contract, typeof(TrackedHandler), lifetime));
        services.AddAadeTesting();

        using (var provider = services.BuildServiceProvider(validateScopes: true))
        {
            for (var i = 0; i < 2; i++)
            {
                using var scope = provider.CreateScope();
                await Exercise(scope.ServiceProvider);
                await Exercise(scope.ServiceProvider);
            }
            Assert.Equal(expectedInstances, log.Handlers.Count);
            Assert.Equal(4, log.Handlers.Sum(h => h.Calls));
            Assert.All(log.Handlers, h => Assert.Equal(lifetime == ServiceLifetime.Singleton ? 0 : 1, h.Disposals));
        }
        Assert.All(log.Handlers, h => Assert.Equal(1, h.Disposals));
    }

    [Fact]
    public async Task Externally_owned_handler_and_unrelated_keyed_registration_are_preserved()
    {
        var services = new ServiceCollection();
        services.AddAuthorization();
        using var owned = new TrackedHandler(new HandlerLog());
        using var other = new TrackedHandler(new HandlerLog());
        services.AddSingleton<IAuthorizationMiddlewareResultHandler>(owned);
        services.AddKeyedSingleton<IAuthorizationMiddlewareResultHandler>("other", other);
        services.AddAadeTesting();
        using (var provider = services.BuildServiceProvider())
        {
            await Exercise(provider);
            Assert.Same(other, provider.GetRequiredKeyedService<IAuthorizationMiddlewareResultHandler>("other"));
        }
        Assert.Equal(1, owned.Calls);
        Assert.Equal(0, other.Calls);
        Assert.Equal(0, owned.Disposals);
        Assert.Equal(0, other.Disposals);
    }

    private static async Task Exercise(IServiceProvider provider)
    {
        var handler = provider.GetRequiredService<IAuthorizationMiddlewareResultHandler>();
        Assert.IsType<RecordingResultHandler>(handler);
        var policy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
        var context = new DefaultHttpContext();
        await handler.HandleAsync(_ => throw new InvalidOperationException("Unexpected forward"), context,
            policy, PolicyAuthorizationResult.Forbid());
        Assert.Equal(404, context.Response.StatusCode);
    }

    private sealed class HandlerLog
    {
        public List<TrackedHandler> Handlers { get; } = [];
    }

    private sealed class TrackedHandler : IAuthorizationMiddlewareResultHandler, IDisposable
    {
        public TrackedHandler(HandlerLog log) => log.Handlers.Add(this);
        public int Disposals { get; private set; }
        public int Calls { get; private set; }

        public Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult result)
        {
            Assert.Equal(0, Disposals);
            Calls++;
            context.Response.StatusCode = 404;
            return Task.CompletedTask;
        }

        public void Dispose() => Disposals++;
    }
}
