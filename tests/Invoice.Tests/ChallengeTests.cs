using System.Security.Claims;
using System.Text.Encodings.Web;
using Aade.Authorization.Testing;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Xunit;

namespace Invoice.Tests;

public sealed class ChallengeTests
{
    private static readonly AuthorizationPair Api = new("Account", "GET", "/account", 200) { DeniedStatus = 401 };
    private static readonly AuthorizationPair Browser = Api with { DeniedStatus = 302, LoginPath = "/Account/Login" };

    [Fact]
    public async Task Mvc_download_drains_the_body_and_checks_the_controller_template_and_constraint()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseTestServer();
        builder.Services.AddControllers().AddApplicationPart(typeof(DownloadController).Assembly);
        builder.Services.AddAuthentication("fixture").AddScheme<AuthenticationSchemeOptions, Auth>("fixture", _ => { });
        builder.Services.AddAuthorization();
        builder.Services.AddAadeTesting();
        await using var app = builder.Build();
        app.UseRouting();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapControllers();
        await app.StartAsync();

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        AuthorizationSender send = app.GetTestServer().SendAsync;
        var download = Api with { RouteTemplate = "api/files/{id:int}", RequireSamePath = true };
        static Action<HttpContext> Download(string mode, string id = "123") => context =>
        {
            Request(mode)(context);
            context.Request.Path = "/api/files/" + id;
        };
        var result = await send.CheckAuthorizationAsync(download, Download("allowed"), Download("anonymous"), timeout.Token);
        result.EnsurePassed();
        Assert.Equal((200, 401), (result.AllowedStatus, result.DeniedStatus));

        var wrong = await send.CheckAuthorizationAsync(download with { RouteTemplate = "/" + download.RouteTemplate },
            Download("allowed"), Download("anonymous"), timeout.Token);
        Assert.Equal(PairVerdict.Inconclusive, wrong.Verdict);
        Assert.Contains("no leading slash", wrong.Message);
        var missing = await send.CheckAuthorizationAsync(download with { DeniedStatus = 404, RequireSamePath = false },
            Download("allowed"), Download("anonymous", "invalid"), timeout.Token);
        Assert.Equal(404, missing.DeniedStatus);
        Assert.Equal(PairVerdict.Inconclusive, missing.Verdict);
    }

    [Fact]
    public async Task Cookie_middleware_accepts_its_own_ticket_and_redirects_anonymous_browsers()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseTestServer();
        builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
        builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie();
        builder.Services.AddAuthorization();
        builder.Services.AddAadeTesting();

        await using var app = builder.Build();
        app.UseRouting();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapGet("/fixture", (HttpContext context) => context.SignInAsync(
            new ClaimsPrincipal(new ClaimsIdentity(CookieAuthenticationDefaults.AuthenticationScheme))));
        app.MapGet("/account", () => "member").RequireAuthorization();
        await app.StartAsync();

        var server = app.GetTestServer();
        var login = await server.SendAsync(ctx =>
        {
            ctx.Request.Method = "GET";
            ctx.Request.Path = "/fixture";
        });
        await using var body = login.Response.Body;
        await body.CopyToAsync(Stream.Null);
        var cookie = Assert.Single(login.Response.Headers.SetCookie)!.Split(';')[0];
        var suite = new AuthorizationSuite();
        var result = await suite.CheckAsync(server.SendAsync, Browser, ctx =>
        {
            Request("allowed")(ctx);
            ctx.Request.Headers.Cookie = cookie;
        }, Request("anonymous"));
        result.EnsurePassed();
        Assert.Equal((200, 302), (result.AllowedStatus, result.DeniedStatus));
        var stale = await suite.CheckAsync(server.SendAsync, Browser with { TestId = "StaleCookie" }, ctx =>
        {
            Request("allowed")(ctx);
            ctx.Request.Headers.Cookie = cookie;
        }, ctx =>
        {
            Request("anonymous")(ctx);
            ctx.Request.Headers.Cookie = cookie.Split('=')[0] + "=invalid-ticket";
        });
        stale.EnsurePassed();
        var report = suite.Complete();
        foreach (var text in new[] { report.ToJson(), report.ToHtml(), report.Summary() })
        {
            Assert.DoesNotContain(cookie, text);
            Assert.DoesNotContain("invalid-ticket", text);
            Assert.DoesNotContain("ReturnUrl", text);
        }
    }

    [Theory]
    [InlineData("/Account/Login?returnUrl=private", true)]
    [InlineData("https://example.test/Account/Login?returnUrl=private", true)]
    [InlineData("https://EXAMPLE.test:443/Account/Login", true)]
    [InlineData("https://other.test/Account/Login", false)]
    [InlineData("https://example.test:7777/Account/Login", false)]
    [InlineData("https://example.test:80/Account/Login", false)]
    [InlineData("https://example.test/other/Account/Login", false)]
    [InlineData("http://example.test/Account/Login", false)]
    [InlineData("//example.test/Account/Login", false)]
    [InlineData("https://Account/Login", false)]
    [InlineData("https://example.test:/Account/Login", false)]
    [InlineData("https://example.test:443:443/Account/Login", false)]
    [InlineData("https://example.test:99999/Account/Login", false)]
    [InlineData("https://example.test/../Account/Login", false)]
    [InlineData("https://user@example.test/Account/Login", false)]
    [InlineData("/other?target=/Account/Login", false)]
    [InlineData("/Account/Login#private", false)]
    [InlineData("/account/login", false)]
    [InlineData("", false)]
    public async Task Redirect_requires_the_configured_login_destination(string location, bool valid)
    {
        await using var app = await Start();
        var suite = new AuthorizationSuite();
        var result = await suite.CheckAsync(app.GetTestServer().SendAsync, Browser, Request("allowed"), Request("redirect", location));
        Assert.Equal(valid ? PairVerdict.BehaviorMatched : PairVerdict.DeniedCaseFailed, result.Verdict);
        Assert.Null(result.Denial);
        var report = suite.Complete();
        Assert.Equal(valid, report.Passed);
        Assert.Contains("/Account/Login", report.ToHtml());
        foreach (var text in new[] { report.ToJson(), report.ToHtml(), report.Summary() })
        {
            Assert.DoesNotContain("private", text);
            Assert.DoesNotContain("example.test", text);
            Assert.DoesNotContain("other.test", text);
        }
    }

    [Theory]
    [InlineData("endpoint", 401)]
    [InlineData("forbid", 401)]
    [InlineData("fake-forbid", 403)]
    [InlineData("rewritten", 401)]
    public async Task A_matching_status_cannot_replace_the_policy_outcome(string mode, int status)
    {
        await using var app = await Start();
        var result = await AuthorizationPairExtensions.CheckAuthorizationAsync(app.GetTestServer().SendAsync, Api with { DeniedStatus = status },
            Request("allowed"), Request(mode));
        Assert.Equal(status, result.DeniedStatus);
        Assert.Equal(PairVerdict.Inconclusive, result.Verdict);
    }

    [Fact]
    public async Task An_existing_redirect_cannot_supply_the_missing_location()
    {
        await using var app = await Start();
        AuthorizationSender send = app.GetTestServer().SendAsync;
        var result = await send.CheckAuthorizationAsync(Browser, Request("allowed"), ctx =>
        {
            Request("redirect")(ctx);
            ctx.Response.Headers.Location = Browser.LoginPath;
        });
        Assert.Equal(302, result.DeniedStatus);
        Assert.Equal(PairVerdict.Inconclusive, result.Verdict);
    }

    [Theory]
    [InlineData("https", "example.test:443", "https://example.test/Account/Login", true)]
    [InlineData("http", "example.test", "http://example.test:80/Account/Login", true)]
    [InlineData("http", "example.test:8080", "http://example.test/Account/Login", false)]
    [InlineData("http", "example.test:8080", "http://example.test:8080/Account/Login", true)]
    [InlineData("http", "example.test:8080", "http://example.test:8080:80/Account/Login", false)]
    [InlineData("https", "example.test", "https://example.test:0443/Account/Login", true)]
    [InlineData("http", "example.test:08080", "http://example.test:8080/Account/Login", true)]
    [InlineData("https", "[::1]", "https://[::1]:0443/Account/Login", true)]
    [InlineData("https", "[::1]", "https://[0:0:0:0:0:0:0:1]/Account/Login", true)]
    [InlineData("https", "[2001:0db8:0:0:0:0:0:1]:8443", "https://[2001:db8::1]:8443/Account/Login", true)]
    [InlineData("https", "[::1]", "https://[::2]/Account/Login", false)]
    [InlineData("https", "[::1]", "https://[::1]:8443/Account/Login", false)]
    [InlineData("https", "[::1]", "https://[::1]:443:443/Account/Login", false)]
    [InlineData("https", "[::1]", "https://[::1]other.test/Account/Login", false)]
    [InlineData("https", "[::1]", "https://[::1/Account/Login", false)]
    [InlineData("https", "example.test", "https://example.test:+443/Account/Login", false)]
    [InlineData("https", "example.test", "https://example.test: 443/Account/Login", false)]
    [InlineData("https", "example.test", "https://example.test:65536/Account/Login", false)]
    [InlineData("https", "example.test:65535", "https://example.test:65535/Account/Login", true)]
    [InlineData("https", "example.test:99999", "https://example.test:99999/Account/Login", false)]
    [InlineData("https", "example.test:bad", "https://example.test:bad/Account/Login", false)]
    [InlineData("https", "example.test:443:443", "https://example.test:443:443/Account/Login", false)]
    public async Task Absolute_redirects_compare_effective_ports(string scheme, string host, string target, bool valid)
    {
        await using var app = await Start();
        AuthorizationSender send = app.GetTestServer().SendAsync;
        var result = await send.CheckAuthorizationAsync(Browser, Request("allowed"), ctx =>
        {
            Request("redirect", target)(ctx);
            ctx.Request.Scheme = scheme;
            ctx.Request.Host = new HostString(host);
        });
        Assert.Equal(valid ? PairVerdict.BehaviorMatched : PairVerdict.DeniedCaseFailed, result.Verdict);
    }

    [Fact]
    public async Task A_login_redirect_can_replace_a_provisional_401()
    {
        await using var app = await Start();
        AuthorizationSender send = app.GetTestServer().SendAsync;
        var result = await send.CheckAuthorizationAsync(Browser, Request("allowed"), ctx =>
        {
            Request("redirect", Browser.LoginPath)(ctx);
            ctx.Response.StatusCode = 401;
        });
        Assert.Equal((200, 302), (result.AllowedStatus, result.DeniedStatus));
        Assert.Equal(PairVerdict.BehaviorMatched, result.Verdict);
    }

    [Fact]
    public async Task A_sender_cannot_hide_a_changed_login_target_at_response_start()
    {
        await using var app = await Start();
        AuthorizationSender send = async (arrange, token) =>
        {
            var response = await app.GetTestServer().SendAsync(arrange, token);
            if (response.Response.StatusCode != 302) return response;
            Assert.Equal("/private-target", response.Response.Headers.Location.ToString());
            var replacement = new DefaultHttpContext();
            replacement.Response.Body = response.Response.Body;
            replacement.Response.StatusCode = 302;
            replacement.Response.Headers.Location = Browser.LoginPath;
            return replacement;
        };
        var result = await send.CheckAuthorizationAsync(Browser, Request("allowed"), context =>
        {
            Request("redirect", Browser.LoginPath)(context);
            context.Response.OnStarting(() =>
            {
                context.Response.Headers.Location = "/private-target";
                return Task.CompletedTask;
            });
        });
        Assert.Equal(PairVerdict.DeniedCaseFailed, result.Verdict);
        Assert.DoesNotContain("private-target", result.Message);
    }

    [Fact]
    public async Task Outer_middleware_cannot_replace_a_wrong_login_target_with_the_right_one()
    {
        await using var app = await Start();
        var result = await AuthorizationPairExtensions.CheckAuthorizationAsync(app.GetTestServer().SendAsync, Browser,
            Request("allowed"), Request("redirect", "/wrong"));
        Assert.Equal(PairVerdict.DeniedCaseFailed, result.Verdict);
    }

    [Fact]
    public async Task Changing_the_request_host_cannot_redefine_the_login_origin()
    {
        await using var app = await Start();
        var result = await AuthorizationPairExtensions.CheckAuthorizationAsync(app.GetTestServer().SendAsync, Browser,
            Request("allowed"), Request("changed-host", "https://other.test/Account/Login"));
        Assert.Equal(302, result.DeniedStatus);
        Assert.Equal(PairVerdict.DeniedCaseFailed, result.Verdict);
    }

    [Fact]
    public async Task Changing_challenge_type_or_login_path_requires_review()
    {
        await using var app = await Start();
        AuthorizationSender sender = app.GetTestServer().SendAsync;
        var suite = new AuthorizationSuite();
        var result = await suite.CheckAsync(sender, Api, Request("allowed"), Request("anonymous"));
        Assert.Equal(PairVerdict.BehaviorMatched, result.Verdict);
        var apiBaseline = suite.Complete().CreateBaseline();
        var browserSuite = new AuthorizationSuite();
        await browserSuite.CheckAsync(sender, Browser, Request("allowed"), Request("redirect", Browser.LoginPath));
        var browserBaseline = AuthorizationBaseline.Parse(browserSuite.Complete().CreateBaseline().ToJson());
        foreach (var (approved, path) in new[] { (apiBaseline, "/Account/Login"), (browserBaseline, "/new-login") })
        {
            var current = new AuthorizationSuite();
            await current.CheckAsync(sender, Browser with { LoginPath = path }, Request("allowed"), Request("redirect", path));
            var report = current.Complete(approved);
            Assert.Equal(0, report.Failed);
            Assert.Equal(BaselineChange.Changed, Assert.Single(report.Changes).Kind);
            Assert.Throws<InvalidOperationException>(report.EnsurePassed);
        }
    }

    [Fact]
    public async Task Leading_slash_diagnostic_keeps_the_template_match_exact()
    {
        await using var app = await Start();
        var result = await AuthorizationPairExtensions.CheckAuthorizationAsync(app.GetTestServer().SendAsync, Api with { RouteTemplate = "account" },
            Request("allowed"), Request("anonymous"));
        Assert.Equal(PairVerdict.Inconclusive, result.Verdict);
        Assert.Contains("starts with a slash", result.Message);
    }

    private static Action<HttpContext> Request(string mode, string? location = null) => ctx =>
    {
        ctx.Request.Method = "GET";
        ctx.Request.Scheme = "https";
        ctx.Request.Host = new HostString("example.test");
        ctx.Request.Path = "/account";
        ctx.Items["mode"] = mode;
        ctx.Items["target"] = location;
    };

    private static async Task<WebApplication> Start()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseTestServer();
        builder.Services.AddAuthentication("fixture").AddScheme<AuthenticationSchemeOptions, Auth>("fixture", _ => { });
        builder.Services.AddAuthorization();
        builder.Services.AddAadeTesting();
        var app = builder.Build();
        app.UseRouting();
        app.UseAuthentication();
        app.Use(async (ctx, next) =>
        {
            await next(ctx);
            if (ctx.Items["mode"] is "rewritten") ctx.Response.StatusCode = 401;
            if (ctx.Items["target"] is "/wrong") ctx.Response.Headers.Location = "/Account/Login";
        });
        app.UseAuthorization();
        app.MapGet("/account", (HttpContext ctx) => Results.StatusCode(ctx.Items["mode"] is "endpoint" ? 401 : 200))
            .RequireAuthorization(p => p.RequireRole("member"));
        await app.StartAsync();
        return app;
    }

    private sealed class Auth(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            if (Context.Items["mode"] is not ("allowed" or "endpoint" or "forbid"))
                return Task.FromResult(AuthenticateResult.NoResult());
            var identity = new ClaimsIdentity("fixture");
            if (Context.Items["mode"] is not "forbid") identity.AddClaim(new Claim(ClaimTypes.Role, "member"));
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name)));
        }

        protected override Task HandleForbiddenAsync(AuthenticationProperties properties)
        {
            Response.StatusCode = 401;
            return Task.CompletedTask;
        }

        protected override Task HandleChallengeAsync(AuthenticationProperties properties)
        {
            Response.StatusCode = Context.Items["mode"] switch
            {
                "redirect" or "changed-host" => 302,
                "fake-forbid" => 403,
                "rewritten" => 404,
                _ => 401
            };
            if (Context.Items["mode"] is "changed-host") Request.Host = new HostString("other.test");
            if (Context.Items["target"] is string { Length: > 0 } target) Response.Headers.Location = target;
            return Task.CompletedTask;
        }
    }
}

[ApiController]
[Route("api/files")]
[Microsoft.AspNetCore.Authorization.Authorize(Roles = "member")]
public sealed class DownloadController : ControllerBase
{
    [HttpGet("{id:int}")]
    public IActionResult Get(int id) => File(new byte[256 * 1024], "application/octet-stream");
}
