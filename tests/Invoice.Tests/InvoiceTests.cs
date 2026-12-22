using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Aade.Authorization.Testing;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Xunit;

namespace Invoice.Tests;

public sealed class InvoiceTests
{
    private static readonly ExpectedDenial Baseline = ExpectedDenial.Load(Path.Combine(AppContext.BaseDirectory, "invoice-baseline.json"));

    [Theory]
    [InlineData("\"ControlId\":\"account.active\",")]
    [InlineData("\"Control\\u0049d\":\"account.active\",")]
    [InlineData("\"Control\\ud800Id\":\"account.active\",")]
    [InlineData("\"controlId\":\"account.active\",")]
    public void A_conflicting_single_request_baseline_cannot_silently_pass(string extra)
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, JsonSerializer.Serialize(Baseline).Insert(1, extra));
            Assert.Throws<JsonException>(() => ExpectedDenial.Load(path));
            File.WriteAllText(path, JsonSerializer.Serialize(Baseline));
            Assert.Equal(Baseline, ExpectedDenial.Load(path));
        }
        finally { File.Delete(path); }
    }

    [Theory]
    [InlineData("active", 403, Verdict.Verified)]
    [InlineData("disabled", 403, Verdict.CoverageLost)]
    [InlineData("owner", 204, Verdict.BehaviorChanged)]
    [InlineData("unnamed", 403, Verdict.Inconclusive)]
    [InlineData("ambiguous", 403, Verdict.Inconclusive)]
    [InlineData("metadata-error", 403, Verdict.Inconclusive)]
    [InlineData("downstream", 403, Verdict.Inconclusive)]
    public async Task Identifies_denial_source(string fixture, int status, Verdict verdict)
    {
        await using var app = await StartApp();
        var (comparison, response) = await Exercise(app, fixture);
        Assert.Equal(status, response.Response.StatusCode);
        Assert.Equal(verdict, comparison.Verdict);
        Assert.DoesNotContain("private", comparison.Message);
        if (fixture == "disabled")
        {
            Assert.False(response.Items.ContainsKey("owner-reached"));
            Assert.Contains("account.active", comparison.Message);
        }
    }

    [Fact]
    public async Task Behavior_only_does_not_depend_on_an_optional_control_label()
    {
        await using var app = await StartApp();
        AuthorizationSender send = app.GetTestServer().SendAsync;
        static Action<HttpContext> Request(string fixture) => context =>
        {
            context.Request.Method = "PUT";
            context.Request.Path = "/invoices/123";
            context.Items["fixture"] = fixture;
        };
        var expected = new AuthorizationPair("Edit", "PUT", "/invoices/{id}", 204);
        var result = await send.CheckAuthorizationAsync(expected, Request("owner"), Request("metadata-error"));
        Assert.Equal((204, 403), (result.AllowedStatus, result.DeniedStatus));
        Assert.Equal(PairVerdict.BehaviorMatched, result.Verdict);
        var strict = await send.CheckAuthorizationAsync(expected with { DeniedBy = "invoice.owner" },
            Request("owner"), Request("metadata-error"));
        Assert.Equal(PairVerdict.Inconclusive, strict.Verdict);
        Assert.DoesNotContain("private", strict.Message);
    }

    [Fact]
    public async Task A_fallback_name_cannot_claim_another_handlers_registered_label()
    {
        await using var app = await StartApp(conflictingName: true);
        var (comparison, response) = await Exercise(app, "active");
        Assert.Equal(403, response.Response.StatusCode);
        Assert.Equal(Verdict.Inconclusive, comparison.Verdict);
        Assert.Null(comparison.ObservedControl);
    }

    [Fact]
    public async Task Missing_recording_is_inconclusive()
    {
        await using var app = await StartApp(record: false);
        var (comparison, response) = await Exercise(app, "active");
        Assert.Equal(403, response.Response.StatusCode);
        Assert.Equal(Verdict.Inconclusive, comparison.Verdict);
    }

    [Fact]
    public async Task Stable_control_ids_survive_a_handler_replacement_and_requests_stay_isolated()
    {
        await using var app = await StartApp(renamed: true);
        var results = await Task.WhenAll(Exercise(app, "active"), Exercise(app, "disabled"));
        Assert.Equal(Verdict.Verified, results[0].Comparison.Verdict);
        Assert.Equal(Verdict.CoverageLost, results[1].Comparison.Verdict);
    }

    [Fact]
    public void Null_input_does_not_consume_a_single_request_probe()
    {
        var probe = new DecisionProbe(Baseline.TestId, Baseline.Variant);
        Assert.Throws<ArgumentNullException>(() => probe.Attach(null!));
        probe.Attach(new DefaultHttpContext());
        Assert.Equal(Verdict.Inconclusive, probe.Compare(Baseline).Verdict);
    }

    [Fact]
    public void A_missing_expectation_is_reported_even_without_evidence()
    {
        var probe = new DecisionProbe(Baseline.TestId, Baseline.Variant);
        Assert.Throws<ArgumentNullException>(() => probe.Compare(null!));
    }

    [Fact]
    public async Task A_reused_probe_cannot_verify_a_previous_requests_denial()
    {
        await using var app = await StartApp();
        var probe = new DecisionProbe(Baseline.TestId, Baseline.Variant);
        var response = await app.GetTestServer().SendAsync(context =>
        {
            context.Request.Method = "PUT";
            context.Request.Path = "/invoices/123";
            context.Items["fixture"] = "active";
            probe.Attach(context);
        });
        await using var body = response.Response.Body;
        await body.CopyToAsync(Stream.Null);
        Assert.Equal(Verdict.Verified, probe.Compare(Baseline).Verdict);
        Assert.Throws<ArgumentNullException>(() => probe.Compare(null!));
        Assert.Throws<InvalidOperationException>(() => probe.Attach(new DefaultHttpContext()));
        Assert.Equal(Verdict.Inconclusive, probe.Compare(Baseline).Verdict);
    }

    [Fact]
    public async Task A_single_probe_checks_the_method_after_all_start_callbacks()
    {
        await using var app = await StartApp();
        var probe = new DecisionProbe(Baseline.TestId, Baseline.Variant);
        var response = await app.GetTestServer().SendAsync(context =>
        {
            context.Request.Method = "PUT";
            context.Request.Path = "/invoices/123";
            context.Items["fixture"] = "active";
            context.Response.OnStarting(() =>
            {
                context.Request.Method = "DELETE";
                return Task.CompletedTask;
            });
            probe.Attach(context);
        });
        await using var body = response.Response.Body;
        await body.CopyToAsync(Stream.Null);
        Assert.Equal(403, response.Response.StatusCode);
        Assert.Equal(Verdict.Inconclusive, probe.Compare(Baseline).Verdict);
    }

    [Fact]
    public async Task A_late_start_callback_cannot_turn_a_changed_status_into_a_verified_denial()
    {
        await using var app = await StartApp();
        var probe = new DecisionProbe(Baseline.TestId, Baseline.Variant);
        var response = await app.GetTestServer().SendAsync(context =>
        {
            context.Request.Method = "PUT";
            context.Request.Path = "/invoices/123";
            context.Items["fixture"] = "active";
            context.Response.OnStarting(() =>
            {
                context.Response.StatusCode = 200;
                return Task.CompletedTask;
            });
            probe.Attach(context);
        });
        await using var body = response.Response.Body;
        await body.CopyToAsync(Stream.Null);
        Assert.Equal(200, response.Response.StatusCode);
        Assert.Equal(Verdict.Inconclusive, probe.Compare(Baseline).Verdict);
    }

    [Fact]
    public async Task Later_status_change_cannot_supply_the_missing_denial()
    {
        await using var app = await StartApp(lateStatus: true);
        var (comparison, response) = await Exercise(app, "active");
        Assert.Equal(403, response.Response.StatusCode);
        Assert.Equal(Verdict.Inconclusive, comparison.Verdict);
    }

    [Fact]
    public async Task An_existing_403_cannot_be_attributed_to_a_silent_handler()
    {
        await using var app = await StartApp(earlyStatus: true);
        var (comparison, response) = await Exercise(app, "active");
        Assert.Equal(403, response.Response.StatusCode);
        Assert.Equal(Verdict.Inconclusive, comparison.Verdict);
    }

    [Fact]
    public async Task Changing_the_baseline_cannot_relabel_the_request()
    {
        await using var app = await StartApp();
        var changedTest = await Exercise(app, "active", Baseline with { TestId = "OtherTest" });
        var changedVariant = await Exercise(app, "active", Baseline with { Variant = "owner" });
        Assert.Equal(Verdict.Inconclusive, changedTest.Comparison.Verdict);
        Assert.Equal(Verdict.Inconclusive, changedVariant.Comparison.Verdict);
    }

    [Fact]
    public async Task A_control_identifier_is_read_once()
    {
        await using var app = await StartApp(singleRead: true);
        var (comparison, _) = await Exercise(app, "active");
        Assert.Equal(Verdict.Verified, comparison.Verdict);
    }

    private static async Task<(DecisionComparison Comparison, HttpContext Response)> Exercise(
        WebApplication app, string fixture, ExpectedDenial? expected = null)
    {
        var probe = new DecisionProbe("NonOwnerCannotEditInvoice", "non-owner");
        var response = await app.GetTestServer().SendAsync(context =>
        {
            context.Request.Method = "PUT";
            context.Request.Path = "/invoices/123";
            context.Items["fixture"] = fixture;
            probe.Attach(context);
        });
        await using var body = response.Response.Body;
        await body.CopyToAsync(Stream.Null);
        return (probe.Compare(expected ?? Baseline), response);
    }

    private static async Task<WebApplication> StartApp(bool record = true, bool renamed = false,
        bool lateStatus = false, bool singleRead = false, bool earlyStatus = false, bool conflictingName = false)
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseTestServer();
        builder.Services.AddAuthentication("fixture").AddScheme<AuthenticationSchemeOptions, FixtureAuth>("fixture", _ => { });
        builder.Services.AddAuthorization(options =>
        {
            options.InvokeHandlersAfterFailure = false;
            options.AddPolicy("edit", policy => policy.AddRequirements(new AccountRequirement(), new OwnerRequirement()));
        });
        builder.Services.AddSingleton<IAuthorizationHandler, AccountHandler>();
        OwnerHandler owner = singleRead ? new SingleReadHandler() : renamed ? new RenamedOwnerHandler() : new OwnerHandler();
        builder.Services.AddSingleton<IAuthorizationHandler>(owner);
        if (conflictingName)
            builder.Services.AddAadeTesting(names => names.Map<AccountHandler>("invoice.owner"));
        else if (record)
            builder.Services.AddSingleton<IAuthorizationMiddlewareResultHandler>(
                new RecordingResultHandler(lateStatus || earlyStatus ? new SilentHandler() : new AuthorizationMiddlewareResultHandler()));
        var app = builder.Build();
        app.UseRouting();
        app.UseAuthentication();
        if (lateStatus || earlyStatus)
            app.Use(async (context, next) =>
            {
                if (earlyStatus) context.Response.StatusCode = 403;
                await next(context);
                if (lateStatus) context.Response.StatusCode = 403;
            });
        app.UseAuthorization();
        app.MapPut("/invoices/{id}", (HttpContext context) =>
            (context.Items["fixture"] as string) == "downstream" ? Results.StatusCode(403) : Results.NoContent()).RequireAuthorization("edit");
        await app.StartAsync();
        return app;
    }

    private sealed class FixtureAuth(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim("actor", "fixture")], Scheme.Name));
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(user, Scheme.Name)));
        }
    }

    private sealed class AccountRequirement : IAuthorizationRequirement { }
    private sealed class OwnerRequirement : IAuthorizationRequirement { }

    private sealed class AccountHandler : AuthorizationHandler<AccountRequirement>, INamedAuthorizationControl
    {
        public string ControlId => "account.active";
        protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, AccountRequirement requirement)
        {
            if (((HttpContext)context.Resource!).Items["fixture"] as string == "disabled")
                context.Fail(new AuthorizationFailureReason(this, "fixture account denial"));
            else context.Succeed(requirement);
            return Task.CompletedTask;
        }
    }

    private class OwnerHandler : AuthorizationHandler<OwnerRequirement>, INamedAuthorizationControl
    {
        public virtual string ControlId => "invoice.owner";
        protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, OwnerRequirement requirement)
        {
            var http = (HttpContext)context.Resource!;
            http.Items["owner-reached"] = true;
            switch (http.Items["fixture"])
            {
                case "metadata-error":
                    context.Fail(new AuthorizationFailureReason(new BrokenMetadataHandler(), "private details"));
                    break;
                case "downstream":
                case "owner": context.Succeed(requirement); break;
                case "unnamed": context.Fail(); break;
                case "ambiguous":
                    context.Fail(new AuthorizationFailureReason(this, "first"));
                    context.Fail(new AuthorizationFailureReason(this, "second"));
                    break;
                default: context.Fail(new AuthorizationFailureReason(this, "private fixture detail")); break;
            }
            return Task.CompletedTask;
        }
    }

    private sealed class SilentHandler : IAuthorizationMiddlewareResultHandler
    {
        public Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult result)
            => Task.CompletedTask;
    }

    private sealed class BrokenMetadataHandler : OwnerHandler
    {
        public override string ControlId => throw new InvalidOperationException("private metadata");
    }

    private sealed class SingleReadHandler : OwnerHandler
    {
        private int reads;
        public override string ControlId => ++reads == 1 ? "invoice.owner" : "other";
    }

    private sealed class RenamedOwnerHandler : OwnerHandler { }
}
