using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Aade.Authorization.Guard;

/// <summary>One reviewed public method and exact RoutePattern.RawText, stored in application source.</summary>
public sealed record PublicRoute(string Method, string Template);

/// <summary>The minimum registered named policy required on a protected method and route.</summary>
public sealed record RequiredPolicy(string Method, string Template, string Policy);

public enum RouteIssue
{
    NoRoutes,
    UnsupportedRoute,
    MissingAuthorization,
    ConflictingAccess,
    UnboundedPublicMethods,
    UnapprovedPublicRoute,
    AmbiguousPublicRoute,
    UnusedApproval,
    PolicyMismatch,
    UnreviewedProtectedRoute,
    UnusedPolicy,
    AmbiguousProtectedRoute
}

public sealed record RouteFinding(RouteIssue Issue, string Method, string Template);

public sealed class RouteReview
{
    internal RouteReview(int count, List<RouteFinding> findings)
    {
        EndpointCount = count;
        Findings = findings.AsReadOnly();
    }

    public int EndpointCount { get; }
    public IReadOnlyList<RouteFinding> Findings { get; }
    public bool Passed => Findings.Count == 0;

    public void EnsurePassed()
    {
        if (Passed) return;
        throw new InvalidOperationException(
            "AADE route review failed. Require authorization or explicitly mark and approve public routes. " +
            "Remove obsolete entries. For PolicyMismatch, check the exact policy name, registration and RequireAuthenticatedUser()." + Environment.NewLine +
            string.Join(Environment.NewLine, Findings.Select(f => $"{f.Issue} | {f.Method} {f.Template}")));
    }
}

public static class RouteGuard
{
    private const string RegistrationKey = "Aade.Authorization.Guard.Registered";

    /// <summary>Validate the final route table during pipeline construction, before serving requests.</summary>
    public static WebApplication UseAadeGuard(this WebApplication app, params PublicRoute[] approvals)
        => Register(app, approvals, null);

    /// <summary>Also require a reviewed named policy with RequireAuthenticatedUser on every protected method.</summary>
    public static WebApplication UseAadePolicyGuard(this WebApplication app, RequiredPolicy[] policies,
        params PublicRoute[] approvals)
    {
        ArgumentNullException.ThrowIfNull(policies);
        return Register(app, approvals, policies);
    }

    private static WebApplication Register(WebApplication app, PublicRoute[] approvals, RequiredPolicy[]? policies)
    {
        ArgumentNullException.ThrowIfNull(app);
        var snapshot = Validate(approvals);
        var required = policies == null ? null : ValidatePolicies(policies, snapshot);
        IApplicationBuilder pipeline = app;
        if (!pipeline.Properties.TryAdd(RegistrationKey, true))
            throw new InvalidOperationException("Register a single AADE route guard.");
        // Deferred until all mappings are complete. No middleware on the request path.
        pipeline.Use(next =>
        {
            var endpoints = app.Services.GetRequiredService<EndpointDataSource>().Endpoints;
            var options = required == null ? null : StaticPolicies(app.Services);
            Review(endpoints, snapshot, required, options).EnsurePassed();
            return next;
        });
        return app;
    }

    /// <summary>Inspect the current route table without starting the server or invoking any endpoint.</summary>
    public static RouteReview ReviewAadeRoutes(this IEndpointRouteBuilder routes, params PublicRoute[] approvals)
    {
        ArgumentNullException.ThrowIfNull(routes);
        return Review(routes.DataSources.SelectMany(s => s.Endpoints), Validate(approvals));
    }

    /// <summary>Preflight the same named policy rules used at startup after all routes have been mapped.</summary>
    public static RouteReview ReviewAadePolicies(this IEndpointRouteBuilder routes, RequiredPolicy[] policies,
        params PublicRoute[] approvals)
    {
        ArgumentNullException.ThrowIfNull(routes);
        ArgumentNullException.ThrowIfNull(policies);
        var snapshot = Validate(approvals);
        return Review(routes.DataSources.SelectMany(s => s.Endpoints), snapshot,
            ValidatePolicies(policies, snapshot), StaticPolicies(routes.ServiceProvider));
    }

    private static AuthorizationOptions StaticPolicies(IServiceProvider services)
    {
        // A custom provider can return a different policy than the one in AuthorizationOptions.
        if (services.GetService<IAuthorizationPolicyProvider>()?.GetType() != typeof(DefaultAuthorizationPolicyProvider))
            throw new InvalidOperationException("AADE named policy review requires AddAuthorization and the default ASP.NET Core policy provider.");
        return services.GetRequiredService<IOptions<AuthorizationOptions>>().Value;
    }

    private static Dictionary<(string Method, string Template), string> ValidatePolicies(
        RequiredPolicy[] policies, Dictionary<PublicRoute, int> approvals)
    {
        var required = new Dictionary<(string, string), string>(policies.Length);
        foreach (var entry in policies)
        {
            if (entry == null || !ValidMethod(entry.Method) || !ValidTemplate(entry.Template) ||
                !ValidTemplate(entry.Policy) || approvals.ContainsKey(new(entry.Method, entry.Template)) ||
                !required.TryAdd((entry.Method, entry.Template), entry.Policy))
                throw new ArgumentException("Supply one valid policy per protected method and template, distinct from public routes.", nameof(policies));
        }
        return required;
    }

    private static Dictionary<PublicRoute, int> Validate(PublicRoute[] approvals)
    {
        ArgumentNullException.ThrowIfNull(approvals);
        var snapshot = new Dictionary<PublicRoute, int>(approvals.Length);
        foreach (var entry in approvals)
        {
            if (entry is null || !ValidMethod(entry.Method) || !ValidTemplate(entry.Template))
                throw new ArgumentException("Use an uppercase HTTP method and the exact nonempty route template.", nameof(approvals));
            if (!snapshot.TryAdd(entry, snapshot.Count))
                throw new ArgumentException("Duplicate public route approval.", nameof(approvals));
        }
        return snapshot;
    }

    private static bool ValidMethod(string method)
    {
        if (string.IsNullOrEmpty(method)) return false;
        foreach (char c in method)
            if (c is < 'A' or > 'Z') return false;
        return true;
    }

    private static bool ValidTemplate(string? template)
    {
        if (string.IsNullOrWhiteSpace(template)) return false;
        foreach (char c in template)
            if (char.IsControl(c)) return false;
        return true;
    }

    private static RouteReview Review(IEnumerable<Endpoint> endpoints, Dictionary<PublicRoute, int> approvals,
        Dictionary<(string Method, string Template), string>? required = null, AuthorizationOptions? options = null)
    {
        var findings = new List<RouteFinding>();
        var seen = required == null ? null : new HashSet<(string, string)>();
        var matches = new int[approvals.Count];
        int count = 0;
        foreach (var endpoint in endpoints)
        {
            count++;
            if (endpoint is not RouteEndpoint route || !ValidTemplate(route.RoutePattern.RawText))
            {
                findings.Add(new(RouteIssue.UnsupportedRoute, "*", "(unknown)"));
                continue;
            }

            var template = route.RoutePattern.RawText!;
            var metadata = endpoint.Metadata;
            var anonymous = metadata.GetMetadata<IAllowAnonymous>() != null;
            // Require the same marker ASP.NET Core checks for missing authorization middleware.
            var declared = metadata.GetMetadata<IAuthorizeData>() != null;
            if (!anonymous && declared && required == null) continue;

            var methods = metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods;
            if (methods != null && methods.Any(m => string.IsNullOrEmpty(m) || !ValidMethod(m.ToUpperInvariant())))
            {
                findings.Add(new(RouteIssue.UnsupportedRoute, "*", template));
                continue;
            }
            if (!anonymous && declared)
            {
                if (methods is not { Count: > 0 })
                {
                    findings.Add(new(RouteIssue.UnreviewedProtectedRoute, "*", template));
                    continue;
                }
                foreach (var method in methods)
                {
                    var verb = method.ToUpperInvariant();
                    var key = (verb, template);
                    if (!required!.TryGetValue(key, out var name))
                        findings.Add(new(RouteIssue.UnreviewedProtectedRoute, verb, template));
                    else if (!seen!.Add(key))
                        findings.Add(new(RouteIssue.AmbiguousProtectedRoute, verb, template));
                    else if (!metadata.GetOrderedMetadata<IAuthorizeData>().Any(a => a.Policy == name) ||
                        options!.GetPolicy(name)?.Requirements.Any(r => r is DenyAnonymousAuthorizationRequirement) != true)
                        findings.Add(new(RouteIssue.PolicyMismatch, verb, template));
                }
                continue;
            }
            if (!anonymous || declared || metadata.GetMetadata<AuthorizationPolicy>() != null ||
                metadata.GetMetadata<IAuthorizationRequirementData>() != null)
            {
                var issue = anonymous ? RouteIssue.ConflictingAccess : RouteIssue.MissingAuthorization;
                findings.Add(new(issue, methods is { Count: > 0 } ? string.Join(",", methods) : "*", template));
                continue;
            }

            if (methods is not { Count: > 0 })
            {
                findings.Add(new(RouteIssue.UnboundedPublicMethods, "*", template));
                continue;
            }
            foreach (var method in methods)
            {
                var key = new PublicRoute(method.ToUpperInvariant(), template);
                if (!approvals.TryGetValue(key, out int index))
                    findings.Add(new(RouteIssue.UnapprovedPublicRoute, key.Method, template));
                else if (++matches[index] == 2)
                    findings.Add(new(RouteIssue.AmbiguousPublicRoute, key.Method, template));
            }
        }

        if (count == 0) findings.Add(new(RouteIssue.NoRoutes, "*", "(empty)"));
        if (required != null)
            foreach (var key in required.Keys)
                if (!seen!.Contains(key))
                    findings.Add(new(RouteIssue.UnusedPolicy, key.Method, key.Template));
        foreach (var (approval, index) in approvals)
            if (matches[index] == 0)
                findings.Add(new(RouteIssue.UnusedApproval, approval.Method, approval.Template));
        return new RouteReview(count, findings);
    }
}
