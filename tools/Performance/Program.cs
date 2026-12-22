using System.Diagnostics;
using Aade.Authorization.Testing;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Patterns;

if (args is ["--defense"])
{
    DefenseBenchmark.Run();
    return 0;
}

if (args is ["--guard"])
{
    await GuardBenchmark.Run();
    return 0;
}

try
{
    const string route = "/api/deliveries/{deliveryId:guid}/accept";
    var endpoint = new RouteEndpoint(_ => Task.CompletedTask, RoutePatternFactory.Parse(route), 0, null, "accept");
    var policy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
    var handler = new RecordingResultHandler(new FixtureHandler());
    var cases = Enumerable.Range(1, 1000).Reverse()
        .Select(i => new AuthorizationPair($"Delivery-{i:D4}", "POST", route, 204)).ToArray();
    var output = Path.Combine(AppContext.BaseDirectory, "TestResults", "performance");
    var report = RunSuite();
    report.EnsurePassed();
    var baseline = report.CreateBaseline().ToJson();
    Console.WriteLine($".NET {Environment.Version}, {cases.Length} scenarios, median of 11 samples");
    Measure("Run suite", 3, () => RunSuite().EnsurePassed());
    Measure("Parse baseline", 5, () => AuthorizationBaseline.Parse(baseline));
    Measure("Summary", 100, () => report.Summary());
    Measure("ToHtml", 5, () => report.ToHtml());
    Measure("WriteTo", 1, () => report.WriteTo(output));
    return 0;

    AuthorizationReport RunSuite()
    {
        var suite = new AuthorizationSuite();
        AuthorizationSender send = Send;
        foreach (var pair in cases)
            suite.CheckAsync(send, pair, c => c.Response.StatusCode = 204, _ => {}).GetAwaiter().GetResult();
        return suite.Complete();
    }

    // Synchronous in-memory policy results isolate AADE from network and database timing.
    async Task<HttpContext> Send(Action<HttpContext> arrange, CancellationToken token)
    {
        var context = new DefaultHttpContext();
        var response = new ResponseFeature();
        context.Features.Set<IHttpResponseFeature>(response);
        context.Request.Method = "POST";
        context.SetEndpoint(endpoint);
        arrange(context);
        var result = response.StatusCode == 204 ? PolicyAuthorizationResult.Success() : PolicyAuthorizationResult.Forbid();
        await handler.HandleAsync(endpoint.RequestDelegate!, context, policy, result);
        await response.Start();
        return context;
    }
}
catch (Exception error)
{
    Console.Error.WriteLine(error);
    return 1;
}

static void Measure(string name, int iterations, Action run)
{
    var times = new double[11];
    var allocations = new long[times.Length];
    for (var i = -3; i < times.Length; i++)
    {
        var bytes = GC.GetAllocatedBytesForCurrentThread();
        var start = Stopwatch.GetTimestamp();
        for (var j = 0; j < iterations; j++) run();
        var elapsed = Stopwatch.GetElapsedTime(start);
        if (i < 0) continue;
        times[i] = elapsed.TotalMilliseconds / iterations;
        allocations[i] = (GC.GetAllocatedBytesForCurrentThread() - bytes) / iterations;
    }
    Array.Sort(times);
    Array.Sort(allocations);
    Console.WriteLine($"{name,-16} {times[times.Length / 2],10:F4} ms {allocations[allocations.Length / 2],12:N0} B/op");
}

sealed class FixtureHandler : IAuthorizationMiddlewareResultHandler
{
    public Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult result)
    {
        if (result.Succeeded) return next(context);
        context.Response.StatusCode = 403;
        return Task.CompletedTask;
    }
}

sealed class ResponseFeature : HttpResponseFeature
{
    private Func<Task>? start;
    public override void OnStarting(Func<object, Task> callback, object state) => start = () => callback(state);
    public Task Start() => start!();
}
