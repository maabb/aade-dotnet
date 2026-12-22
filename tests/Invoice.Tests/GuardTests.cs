using Aade.Authorization.Guard;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Invoice.Tests;

public sealed class GuardTests
{
    private static readonly PublicRoute Health = new("GET", "/health");

    private static WebApplication Create(bool controllers = false)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Services.AddAuthentication().AddCookie();
        builder.Services.AddAuthorization(o =>
        {
            o.AddPolicy("edit", p => p.RequireAuthenticatedUser().RequireRole("editor"));
            o.AddPolicy("weak", p => p.RequireAssertion(_ => true));
        });
        if (controllers) builder.Services.AddControllers().AddApplicationPart(typeof(GuardController).Assembly);
        return builder.Build();
    }

    [Fact, Trait("Category", "Unit")]
    public async Task Empty_table_fails_and_review_can_be_repeated_after_mapping()
    {
        await using var app = Create();
        Assert.Equal(RouteIssue.NoRoutes, Assert.Single(app.ReviewAadeRoutes().Findings).Issue);
        app.MapGet("/users", () => "private").RequireAuthorization();
        var review = app.ReviewAadeRoutes();
        Assert.Equal(1, review.EndpointCount);
        review.EnsurePassed();
        Assert.Equal(RouteIssue.UnusedApproval, Assert.Single(app.ReviewAadeRoutes(Health).Findings).Issue);
    }

    [Theory, Trait("Category", "Unit")]
    [InlineData("get", "/health")]
    [InlineData("GET\n", "/health")]
    [InlineData("*", "/health")]
    [InlineData("GET", "")]
    [InlineData("GET", "/health\r\n")]
    [InlineData(null, "/health")]
    [InlineData("GET", null)]
    public async Task Bad_approval_is_rejected(string? method, string? template)
    {
        await using var app = Create();
        Assert.Throws<ArgumentException>(() => app.UseAadeGuard(new PublicRoute(method!, template!)));
        app.UseAadeGuard();
    }

    [Fact, Trait("Category", "Unit")]
    public async Task Reject_duplicate_rules_and_registration()
    {
        await using var app = Create();
        Assert.Throws<ArgumentNullException>(() => app.ReviewAadeRoutes(null!));
        Assert.Throws<ArgumentException>(() => app.ReviewAadeRoutes([null!]));
        Assert.Throws<ArgumentException>(() => app.UseAadeGuard(Health, Health));
        app.UseAadeGuard();
        Assert.Throws<InvalidOperationException>(() => app.UseAadeGuard());
    }

    [Fact, Trait("Category", "Unit")]
    public async Task Approval_cannot_grant_access_or_cover_another_method()
    {
        await using var app = Create();
        app.MapGet("/health", () => "undeclared");
        app.MapPost("/health", () => "public").AllowAnonymous();
        var review = app.ReviewAadeRoutes(Health);
        Assert.Equal(2, review.EndpointCount);
        Assert.Contains(new RouteFinding(RouteIssue.MissingAuthorization, "GET", "/health"), review.Findings);
        Assert.Contains(new RouteFinding(RouteIssue.UnapprovedPublicRoute, "POST", "/health"), review.Findings);
        Assert.Contains(new RouteFinding(RouteIssue.UnusedApproval, "GET", "/health"), review.Findings);
    }

    [Fact, Trait("Category", "Unit")]
    public async Task Public_route_needs_one_approval_per_explicit_method_and_exact_template()
    {
        await using var app = Create();
        app.MapMethods("/health", ["GET", "HEAD"], () => "public").AllowAnonymous();
        var issue = Assert.Single(app.ReviewAadeRoutes(Health).Findings);
        Assert.Equal(new RouteFinding(RouteIssue.UnapprovedPublicRoute, "HEAD", "/health"), issue);
        PublicRoute head = new("HEAD", "/health");
        app.ReviewAadeRoutes(head, Health).EnsurePassed();
        Assert.False(app.ReviewAadeRoutes(head, new("GET", "/HEALTH")).Passed);
    }

    [Fact, Trait("Category", "Unit")]
    public async Task Reject_unbounded_public_routes_and_ambiguous_approvals()
    {
        await using var app = Create();
        app.Map("/all", (HttpContext _) => Task.CompletedTask).AllowAnonymous();
        app.MapGet("/health", () => "a").RequireHost("a.example").AllowAnonymous();
        app.MapGet("/health", () => "b").RequireHost("b.example").AllowAnonymous();
        var findings = app.ReviewAadeRoutes(Health).Findings;
        Assert.Contains(findings, f => f.Issue == RouteIssue.UnboundedPublicMethods);
        Assert.Contains(findings, f => f.Issue == RouteIssue.AmbiguousPublicRoute);
    }

    [Fact]
    public async Task Group_metadata_and_MVC_attributes_are_included()
    {
        await using var app = Create(controllers: true);
        app.MapControllers();
        var api = app.MapGroup("/api").RequireAuthorization();
        api.MapGet("/orders", () => "private");
        api.MapGet("/oops", () => "public").AllowAnonymous();
        var review = app.ReviewAadeRoutes(new("GET", "/api/oops"), new("GET", "guard/open"));
        // The test assembly also contains DownloadController.
        Assert.Equal(5, review.EndpointCount);
        Assert.Contains(new RouteFinding(RouteIssue.ConflictingAccess, "GET", "/api/oops"), review.Findings);
        Assert.Contains(new RouteFinding(RouteIssue.ConflictingAccess, "GET", "guard/open"), review.Findings);
        Assert.Equal(2, review.Findings.Count(f => f.Issue == RouteIssue.ConflictingAccess));
    }

    private sealed class OtherProvider(Microsoft.Extensions.Options.IOptions<AuthorizationOptions> options)
        : DefaultAuthorizationPolicyProvider(options)
    {
        public override Task<AuthorizationPolicy?> GetPolicyAsync(string name) =>
            base.GetPolicyAsync("weak");
    }

    [Fact]
    public async Task Strict_checks_reject_providers_that_can_replace_the_reviewed_policy()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Services.AddAuthorization(o =>
        {
            o.AddPolicy("edit", p => p.RequireAuthenticatedUser());
            o.AddPolicy("weak", p => p.RequireAssertion(_ => true));
        });
        builder.Services.AddSingleton<IAuthorizationPolicyProvider, OtherProvider>();
        await using var app = builder.Build();
        app.MapPut("/orders", () => "order").RequireAuthorization("edit");
        RequiredPolicy[] policies = [new("PUT", "/orders", "edit")];
        var reviewError = Assert.Throws<InvalidOperationException>(() => app.ReviewAadePolicies(policies));
        app.UseAadePolicyGuard(policies);
        var startupError = await Assert.ThrowsAsync<InvalidOperationException>(() => app.StartAsync());
        Assert.Contains("default ASP.NET Core policy provider", reviewError.Message);
        Assert.Equal(reviewError.Message, startupError.Message);
    }

    [Fact]
    public async Task Strict_guard_accepts_group_policy_and_public_exception()
    {
        await using var app = Create();
        app.MapGroup("/api").RequireAuthorization("edit").MapPut("/orders", () => "order");
        app.MapGet("/health", () => "ok").AllowAnonymous();
        RequiredPolicy[] required = [new("PUT", "/api/orders", "edit")];
        app.ReviewAadePolicies(required, Health).EnsurePassed();
        app.UseAadePolicyGuard(required, Health);
        required[0] = new("GET", "/wrong", "edit");
        await app.StartAsync();
    }

    [Theory]
    [InlineData("edit", "login")]
    [InlineData("edit", "other")]
    [InlineData("unknown", "unknown")]
    [InlineData("weak", "weak")]
    public async Task Strict_guard_stops_downgraded_missing_or_weak_policy(string expected, string actual)
    {
        await using var app = Create();
        var route = app.MapPut("/orders", () => "order");
        if (actual == "login") route.RequireAuthorization();
        else route.RequireAuthorization(actual);
        RequiredPolicy[] policies = [new("PUT", "/orders", expected)];
        var finding = Assert.Single(app.ReviewAadePolicies(policies).Findings);
        Assert.Equal(RouteIssue.PolicyMismatch, finding.Issue);
        app.UseAadePolicyGuard(policies);
        var failure = await Assert.ThrowsAsync<InvalidOperationException>(() => app.StartAsync());
        Assert.Contains("PolicyMismatch | PUT /orders", failure.Message);
    }

    [Fact]
    public async Task Strict_inventory_rejects_duplicate_missing_and_extra_entries()
    {
        await using var app = Create();
        RequiredPolicy put = new("PUT", "/orders", "edit");
        Assert.Throws<ArgumentException>(() => app.UseAadePolicyGuard([put, put]));
        Assert.Throws<ArgumentException>(() => app.UseAadePolicyGuard([put], new PublicRoute("PUT", "/orders")));
        app.UseAadePolicyGuard([put, new("GET", "/removed", "edit")]);
        app.MapPut("/orders", () => "a").RequireHost("a.example").RequireAuthorization("edit");
        app.MapPut("/orders", () => "b").RequireHost("b.example").RequireAuthorization("edit");
        app.MapPost("/orders", () => "new").RequireAuthorization("edit");
        var failure = await Assert.ThrowsAsync<InvalidOperationException>(() => app.StartAsync());
        Assert.Contains("AmbiguousProtectedRoute | PUT /orders", failure.Message);
        Assert.Contains("UnusedPolicy | GET /removed", failure.Message);
        Assert.Contains("UnreviewedProtectedRoute | POST /orders", failure.Message);
    }

    [Fact]
    public async Task Fallback_alone_does_not_count_as_a_declaration()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Services.AddAuthentication().AddCookie();
        builder.Services.AddAuthorization(options => options.FallbackPolicy = options.DefaultPolicy);
        await using var app = builder.Build();
        app.MapGet("/implicit", () => "private");
        app.UseAadeGuard();
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => app.StartAsync());
        Assert.Contains("MissingAuthorization | GET /implicit", error.Message);
    }

    [Fact]
    public async Task Startup_rejects_conflicts_even_if_public_route_was_approved()
    {
        await using var app = Create();
        app.MapGet("/health", () => "ok").RequireAuthorization().AllowAnonymous();
        app.UseAadeGuard(Health);
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => app.StartAsync());
        Assert.Contains("ConflictingAccess | GET /health", error.Message);
    }

    [Fact]
    public async Task Parallel_reviews_share_no_approval_state()
    {
        await using var app = Create();
        app.MapGet("/health", () => "ok").AllowAnonymous();
        app.UseAadeGuard(Health);
        await app.StartAsync();
        var results = await Task.WhenAll(Enumerable.Range(0, 12).Select(i => Task.Run(() =>
            app.ReviewAadeRoutes(i % 2 == 0 ? [Health] : []).Passed)));
        Assert.Equal(Enumerable.Range(0, 12).Select(i => i % 2 == 0), results);
    }

    [Fact]
    public async Task Startup_checks_even_late_mappings_without_invoking_handlers()
    {
        await using var app = Create();
        app.UseAadeGuard(Health);
        app.MapGet("/health", () => "public").AllowAnonymous();
        int writes = 0;
        app.MapPost("/orders/{id:int}", (int id) => Interlocked.Increment(ref writes));
        var failure = await Assert.ThrowsAsync<InvalidOperationException>(() => app.StartAsync());
        Assert.Contains("MissingAuthorization | POST /orders/{id:int}", failure.Message);
        Assert.Equal(0, writes);
    }

    [Fact]
    public async Task Corrected_configuration_preserves_framework_challenges_and_public_responses()
    {
        await using var app = Create();
        PublicRoute[] approvals = [Health];
        app.UseAadeGuard(approvals);
        approvals[0] = new("GET", "/different");
        app.MapGet("/health", () => "healthy").AllowAnonymous();
        app.MapGet("/orders", () => "private").RequireAuthorization();
        await app.StartAsync();
        using var client = app.GetTestClient();
        Assert.Equal("healthy", await client.GetStringAsync("/health"));
        using var response = await client.GetAsync("/orders");
        Assert.True((int)response.StatusCode is 302 or 401);
        Assert.DoesNotContain("private", await response.Content.ReadAsStringAsync());
    }
}

[Authorize, Route("guard")]
public sealed class GuardController : ControllerBase
{
    [HttpGet("open"), AllowAnonymous]
    public string Open() => "open";

    [HttpGet("closed")]
    public string Closed() => "closed";
}
