using System.Diagnostics;
using Aade.Authorization.Guard;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;

internal static class GuardBenchmark
{
    internal static async Task Run()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        await using var app = builder.Build();
        var approvals = new List<PublicRoute>();
        for (int i = 0; i < 2000; i++)
        {
            string path = $"/resources/{i}/{{id:int}}";
            var endpoint = app.MapGet(path, (HttpContext _) => Task.CompletedTask);
            if (i % 4 == 0)
            {
                endpoint.AllowAnonymous();
                approvals.Add(new("GET", path));
            }
            else endpoint.RequireAuthorization("reader");
        }

        // RouteEndpointDataSource can rebuild request delegates on every enumeration.
        // Materialize once, as the host's composite endpoint source does.
        var sources = ((IEndpointRouteBuilder)app).DataSources;
        var endpoints = sources.SelectMany(s => s.Endpoints).ToArray();
        sources.Clear();
        sources.Add(new DefaultEndpointDataSource(endpoints));
        var input = approvals.ToArray();
        const int iterations = 20;
        var elapsed = new double[11];
        var allocated = new long[11];
        for (int sample = -5; sample < elapsed.Length; sample++)
        {
            var bytes = GC.GetAllocatedBytesForCurrentThread();
            var start = Stopwatch.GetTimestamp();
            for (int j = 0; j < iterations; j++)
                app.ReviewAadeRoutes(input).EnsurePassed();
            var duration = Stopwatch.GetElapsedTime(start);
            if (sample < 0) continue;
            elapsed[sample] = duration.TotalMilliseconds / iterations;
            allocated[sample] = (GC.GetAllocatedBytesForCurrentThread() - bytes) / iterations;
        }
        Array.Sort(elapsed);
        Array.Sort(allocated);
        Console.WriteLine($".NET {Environment.Version}, 2000 routes, 500 approvals, 11 x {iterations} warm reviews");
        Console.WriteLine($"Median {elapsed[5]:F3} ms, range {elapsed[0]:F3}-{elapsed[^1]:F3} ms, {allocated[5]} B/review");
    }
}
