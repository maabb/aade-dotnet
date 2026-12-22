using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.Extensions.DependencyInjection;

namespace Aade.Authorization.Testing;

/// <summary>Labels existing explicit failures in the test host. Matching uses the exact handler type.</summary>
public sealed class ControlNames
{
    internal Dictionary<Type, string> Entries { get; } = [];

    public ControlNames Map<THandler>(string id) where THandler : IAuthorizationHandler
    {
        if (!DecisionProbe.ValidId(id))
            throw new ArgumentException("Use a public ID of 1–100 ASCII letters, digits, dots, underscores or hyphens.", nameof(id));
        if (Entries.ContainsValue(id) || !Entries.TryAdd(typeof(THandler), id))
            throw new ArgumentException("Each handler and control ID must be registered only once.", nameof(id));
        return this;
    }
}

public static class TestHostRegistration
{
    /// <summary>Call last in test services, after authorization and any custom result handler.</summary>
    public static IServiceCollection AddAadeTesting(this IServiceCollection services, Action<ControlNames>? configure = null)
    {
        var type = typeof(IAuthorizationMiddlewareResultHandler);
        var current = services.LastOrDefault(d => !d.IsKeyedService && d.ServiceType == type)
            ?? throw new InvalidOperationException("Register ASP.NET Core authorization before AddAadeTesting.");
        if (services.Any(d => d.ServiceKey is InnerKey) || current.ImplementationInstance is RecordingResultHandler
            || current.ImplementationType == typeof(RecordingResultHandler))
            throw new InvalidOperationException("AADE recording has already been registered.");

        var labels = new ControlNames();
        if (configure != null)
        {
            AuthorizationPairExtensions.RequireSynchronous(configure, nameof(configure));
            configure(labels);
        }
        var names = new Dictionary<Type, string>(labels.Entries);
        // Keep the original service under a private key so DI retains lifetime and disposal ownership.
        var key = new InnerKey();
        var inner = current.ImplementationInstance is { } instance
            ? ServiceDescriptor.KeyedSingleton(type, key, instance)
            : current.ImplementationFactory is { } factory
                ? ServiceDescriptor.DescribeKeyed(type, key, (sp, _) => factory(sp), current.Lifetime)
                : ServiceDescriptor.DescribeKeyed(type, key, current.ImplementationType!, current.Lifetime);
        services[services.IndexOf(current)] = inner;
        services.Add(ServiceDescriptor.Describe(type, sp => new RecordingResultHandler(
            sp.GetRequiredKeyedService<IAuthorizationMiddlewareResultHandler>(key))
        { Names = names }, current.Lifetime));
        return services;
    }

    private sealed class InnerKey;
}
