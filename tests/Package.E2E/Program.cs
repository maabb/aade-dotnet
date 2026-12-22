using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Aade.Authorization.Guard;
using Aade.Authorization.Testing;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

var output = Path.GetFullPath(args.FirstOrDefault() ?? "artifacts/e2e");
#if NET8_0
output = Path.Combine(output, "net8.0");
#endif
Directory.CreateDirectory(output);
await DefenseChecks.RunAsync();
var health = new PublicRoute("GET", "/health");
var brokenBuilder = WebApplication.CreateBuilder();
brokenBuilder.Logging.ClearProviders();
brokenBuilder.WebHost.UseTestServer();
await using (var broken = brokenBuilder.Build())
{
    broken.UseAadeGuard(health);
    broken.MapGet("/health", () => "ok").AllowAnonymous();
    broken.MapPost("/health", () => "unreviewed").AllowAnonymous();
    broken.MapGet("/account", () => "undeclared");
    try
    {
        await broken.StartAsync();
        throw new Exception("An invalid application started.");
    }
    catch (InvalidOperationException failure) when (
        failure.Message.Contains("UnapprovedPublicRoute | POST /health") &&
        failure.Message.Contains("MissingAuthorization | GET /account"))
    {
        Check(true, "Guard stops startup for an unreviewed method and an undeclared endpoint");
    }
}

var builder = WebApplication.CreateBuilder();
builder.Logging.ClearProviders();
builder.WebHost.UseTestServer();
builder.Services.AddAuthentication("fixture").AddScheme<AuthenticationSchemeOptions, FixtureAuth>("fixture", _ => { });
builder.Services.AddAuthorization(o => o.AddPolicy("edit", p =>
    p.RequireAuthenticatedUser().AddRequirements(new Active(), new Editor())));
builder.Services.AddSingleton<IAuthorizationHandler, ActiveHandler>();
builder.Services.AddSingleton<IAuthorizationHandler, EditorHandler>();
builder.Services.AddAadeTesting(names => names.Map<ActiveHandler>("account.active").Map<EditorHandler>("document.edit"));

await using var app = builder.Build();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.UseAadeGuard(health);
app.MapGet("/health", () => "ok").AllowAnonymous();
var documents = new Dictionary<string, int>();
app.MapPut("/documents/{key}", (string key) =>
{
    documents[key] = documents.GetValueOrDefault(key) + 1;
    return Results.NoContent();
}).RequireAuthorization("edit");
app.MapPut("/business/{key}", (HttpContext context) =>
    Results.StatusCode(context.User.HasClaim("editor", "True") ? 204 : 403)).RequireAuthorization();
app.MapGet("/account", () => Results.NoContent()).RequireAuthorization();
await app.StartAsync();
using (var client = app.GetTestClient())
{
    Check(await client.GetStringAsync("/health") == "ok", "Corrected app starts and serves the reviewed public route");
    using var blocked = await client.PutAsync("/documents/no-login", null);
    Check((int)blocked.StatusCode == 401 && documents.Count == 0, "Anonymous write is challenged without side effects");
}
#if NET10_0_OR_GREATER
var server = app.GetTestServer();
#else
AuthorizationSender server = app.GetTestServer().SendAsync;
#endif
var strict = new AuthorizationPair("DocumentEdit", "PUT", "/documents/{key}", 204, "document.edit");
var behavior = strict with { TestId = "PermissionCheck", DeniedBy = null };

var writes = new AuthorizationSuite();
var write = await writes.CheckWriteAsync(app.GetTestServer().SendAsync, strict,
    Request("tracked", editor: true), Request("tracked"),
    _ => Task.FromResult(documents.GetValueOrDefault("synthetic-tracked")),
    (before, after) => after == before + 1);
write.EnsurePassed();
var writeReport = writes.Complete();
Check(writeReport.CreateBaseline().Scenarios.Single().VerifyWrite && documents["synthetic-tracked"] == 1,
    "Write check verifies one allowed transition and no denied change");
SaveAndVerifyWrites(writeReport);
documents.Remove("synthetic-tracked");

var clean = new AuthorizationSuite();
await clean.CheckAsync(server, strict, Request("one", editor: true), Request("two"));
await clean.CheckAsync(server, behavior, Request("three", editor: true), Request("four"));
Check(documents.Count == 2 && documents["synthetic-one"] == 1 && documents["synthetic-three"] == 1,
    "Only allowed writes reached the endpoint");
var approved = clean.Complete();
approved.EnsurePassed();
Check(approved.Verified == 1 && approved.BehaviorMatched == 1, "Strict and behavioral checks stay distinct");
var baselinePath = Path.Combine(output, "reviewed.json");
var original = approved.CreateBaseline().ToJson();
File.WriteAllText(baselinePath, original);
var baseline = AuthorizationBaseline.Load(baselinePath);

var replay = new AuthorizationSuite();
await replay.CheckAsync(server, behavior, Request("five", editor: true), Request("six"));
await replay.CheckAsync(server, strict, Request("seven", editor: true), Request("eight"));
var green = replay.Complete(baseline);
green.EnsurePassed();
Check(green.Changes.Count == 0 && green.CreateBaseline().ToJson() == original, "Baseline survives a reordered run");
SaveAndVerify(green, "passing");

var samePath = strict with { RequireSamePath = true };
var drift = await server.CheckAuthorizationAsync(samePath, Request("original", editor: true), Request("different"));
Check(drift is { Verdict: PairVerdict.Inconclusive, Denial.Verdict: Verdict.Verified }
    && !drift.Message.Contains("synthetic-"), "Different paths invalidate a same-path pair without exposing the keys");
var sameResource = new AuthorizationSuite();
await sameResource.CheckAsync(server, samePath, Request("same", editor: true), Request("same"));
var sameResourceReport = sameResource.Complete();
Check(documents["synthetic-same"] == 1
    && AuthorizationBaseline.Parse(sameResourceReport.CreateBaseline().ToJson()).Scenarios.Single().RequireSamePath,
    "Same-path policy survives approval and only the allowed request writes");

var api = new AuthorizationPair("ApiSignIn", "GET", "/account", 204) { DeniedStatus = 401 };
var browser = api with { TestId = "BrowserSignIn", DeniedStatus = 302, LoginPath = "/Account/Login" };
var challenges = new AuthorizationSuite();
await challenges.CheckAsync(server, api, Account(true), Account(false));
await challenges.CheckAsync(server, browser, Account(true), Account(false, redirect: true));
var challengeReport = challenges.Complete();
challengeReport.EnsurePassed();
Check(challengeReport.BehaviorMatched == 2 && challengeReport.Verified == 0, "401 and login redirects require challenge evidence");
SaveAndVerify(challengeReport, "challenges");
var approvedChallenges = AuthorizationBaseline.Parse(challengeReport.CreateBaseline().ToJson());
Check(approvedChallenges.Scenarios.SequenceEqual([api, browser]), "Challenge expectations survive baseline serialization");

// The imported MSBuild target must display both added IDs, even when only case differs.
var summarySuite = new AuthorizationSuite();
await summarySuite.CheckAsync(server, strict, Request("summary", editor: true), Request("negative"));
await summarySuite.CheckAsync(server, behavior, Request("replay", editor: true), Request("negative"));
foreach (var id in new[] { "SignIn", "signin" })
    await summarySuite.CheckAsync(server, api with { TestId = id }, Account(true), Account(false));
var summaryReport = summarySuite.Complete(baseline);
summaryReport.EnsurePassed();
summaryReport.WriteTo();

try
{
    AuthorizationBaseline.Parse(original.Replace("\"allowedStatus\": 204", "\"allowedStatus\": 200, \"allowedStatus\": 204"));
    throw new InvalidOperationException("Duplicate baseline property was accepted");
}
catch (JsonException) { Check(true, "Duplicate baseline properties are rejected"); }

var unrelated = await server.CheckAuthorizationAsync(behavior with { RouteTemplate = "/business/{key}" },
    Request("policy-success", editor: true, route: "business"), Request("endpoint-denial", route: "business"));
Check(unrelated is { AllowedStatus: 204, DeniedStatus: 403, Verdict: PairVerdict.Inconclusive },
    "An endpoint-generated 403 cannot pass a policy check");
var partial = new AuthorizationSuite();
await partial.CheckAsync(server, strict, Request("repeated", editor: true), Request("unrelated"));
try
{
    await partial.CheckAsync(server, strict with { DeniedBy = null }, Request("duplicate"), Request("duplicate"));
    throw new Exception("Duplicate scenario was accepted");
}
catch (InvalidOperationException)
{
    ExpectFailure(() => partial.Complete(), "A rejected duplicate cannot disappear from an approved run");
}

var regression = new AuthorizationSuite();
var denied = await regression.CheckAsync(server, strict, Request("nine", editor: true),
    Request("ten", editor: true, active: false));
Check(denied.Verdict == PairVerdict.CoverageLost && denied.Denial?.ObservedControl == "account.active",
    "A different handler produced the same 403");
var invalid = await regression.CheckAsync(server, strict with { TestId = "DisabledFixture" },
    Request("eleven", editor: true, active: false), Request("twelve", active: false));
Check(invalid.Verdict == PairVerdict.AllowedCaseFailed && invalid.Denial?.Verdict == Verdict.Inconclusive,
    "Both requests failed and the denial had multiple reasons");
var access = await regression.CheckAsync(server, strict with { TestId = "UnexpectedAccess" },
    Request("thirteen", editor: true), Request("fourteen", editor: true));
Check(access.Verdict == PairVerdict.DeniedCaseFailed && documents.ContainsKey("synthetic-fourteen"),
    "An unexpected write failed the denied case");
var red = regression.Complete(baseline);
Check(!red.Passed && red.Failed == 3 && red.Changes.Any(c => c.Kind == BaselineChange.Missing && c.TestId == "PermissionCheck"),
    "The suite detected a removed check and all three failures");
SaveAndVerify(red, "regression");
Check(File.ReadAllText(baselinePath) == original, "Comparison left the approved baseline unchanged");
ExpectFailure(red.EnsurePassed, "A broken suite fails the CI assertion");
ExpectFailure(() => red.CreateBaseline(), "A broken suite cannot create a passing baseline");

// Overwrite the same files in both directions, including a shorter report after a failure.
var refresh = Directory.CreateTempSubdirectory("aade-e2e-");
try
{
    foreach (var report in new[] { green, red, green })
    {
        report.WriteTo(refresh.FullName);
        if (File.ReadAllText(Path.Combine(refresh.FullName, "index.html")) != report.ToHtml()
            || File.ReadAllText(Path.Combine(refresh.FullName, "report.json")) != report.ToJson()
            || File.ReadAllText(Path.Combine(refresh.FullName, "summary.txt")) != report.Summary()
            || refresh.GetFiles().Length != 3)
            throw new InvalidOperationException("Report refresh left stale or incomplete files.");
    }
    Check(true, "Passing, failing and recovered reports fully replace each other");

    var singlePath = Path.Combine(refresh.FullName, "single.json");
    var single = new ExpectedDenial("DocumentEdit", "PUT", "/documents/{key}", "denied", "document.edit");
    File.WriteAllText(singlePath, JsonSerializer.Serialize(single));
    Check(ExpectedDenial.Load(singlePath) == single, "The package loads single-request expectations");
    File.WriteAllText(singlePath, JsonSerializer.Serialize(single with { Method = "PUT\n" }));
    try
    {
        ExpectedDenial.Load(singlePath);
        throw new InvalidOperationException("A malformed single-request expectation was accepted.");
    }
    catch (JsonException) { Check(true, "The package rejects invalid single-request methods"); }
}
finally { refresh.Delete(recursive: true); }
Console.WriteLine($"End-to-end checks passed. Reports in {output}");

static Action<HttpContext> Account(bool signedIn, bool redirect = false) => ctx =>
{
    ctx.Request.Method = "GET";
    ctx.Request.Path = "/account";
    if (signedIn) ctx.Items["identity"] = new ClaimsIdentity("fixture");
    if (redirect) ctx.Items["browser"] = true;
};

static Action<HttpContext> Request(string key, bool editor = false, bool active = true, string route = "documents") => context =>
{
    context.Request.Method = "PUT";
    context.Request.Path = $"/{route}/synthetic-{key}";
    context.Request.QueryString = new QueryString("?token=synthetic-secret");
    context.Request.Headers.Cookie = "sid=synthetic-cookie";
    context.Items["identity"] = new ClaimsIdentity([
        new Claim(ClaimTypes.Name, "synthetic-identity"),
        new Claim("active", active.ToString()), new Claim("editor", editor.ToString())], "fixture");
};

void SaveAndVerifyWrites(AuthorizationReport report)
{
    report.WriteTo(Path.Combine(output, "writes"));
    var restored = AuthorizationBaseline.Parse(report.CreateBaseline().ToJson());
    Check(restored.Scenarios.Single() is { VerifyWrite: true, RequireSamePath: true }
        && !report.ToJson().Contains("synthetic-"), "Write expectations persist without snapshot data");
}

void SaveAndVerify(AuthorizationReport report, string name)
{
    var path = Path.Combine(output, name);
    report.WriteTo(path);
    var files = new[] { "report.json", "index.html", "summary.txt" }.Select(f => File.ReadAllText(Path.Combine(path, f))).ToArray();
    using var json = JsonDocument.Parse(files[0]);
    Check(json.RootElement.GetProperty("passed").GetBoolean() == report.Passed
        && files[1].Contains(report.Passed ? "Passed" : "Review required")
        && files[2] == report.Summary(), $"JSON, HTML and text agree for {name}");
    Check(files.All(f => !f.Contains("synthetic-")) && !original.Contains("synthetic-"), $"No sensitive fixture data in {name}");
}

static void ExpectFailure(Action action, string label)
{
    try { action(); }
    catch (InvalidOperationException) { Check(true, label); return; }
    throw new InvalidOperationException(label);
}

static void Check(bool condition, string label)
{
    if (!condition) throw new InvalidOperationException(label);
    Console.WriteLine("PASS " + label);
}

sealed class FixtureAuth(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override Task<AuthenticateResult> HandleAuthenticateAsync() => Task.FromResult(
        Context.Items["identity"] is ClaimsIdentity identity
            ? AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name))
            : AuthenticateResult.NoResult());

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        if (!Context.Items.ContainsKey("browser")) return base.HandleChallengeAsync(properties);
        Response.Redirect("/Account/Login?returnUrl=synthetic-secret");
        return Task.CompletedTask;
    }
}

sealed class Active : IAuthorizationRequirement;
sealed class Editor : IAuthorizationRequirement;
sealed class ActiveHandler : AuthorizationHandler<Active>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, Active requirement)
    {
        if (context.User.HasClaim("active", "True")) context.Succeed(requirement);
        else context.Fail(new AuthorizationFailureReason(this, "synthetic-active-reason"));
        return Task.CompletedTask;
    }
}

sealed class EditorHandler : AuthorizationHandler<Editor>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, Editor requirement)
    {
        if (context.User.HasClaim("editor", "True")) context.Succeed(requirement);
        else context.Fail(new AuthorizationFailureReason(this, "synthetic-editor-reason"));
        return Task.CompletedTask;
    }
}
