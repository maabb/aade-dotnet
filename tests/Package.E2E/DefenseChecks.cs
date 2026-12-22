using System.Net;
using System.Net.Http.Json;
using System.Text;
using Aade.Authorization.Guard;
using Aade.Web.Defense;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

internal static class DefenseChecks
{
    private sealed record SignIn(string Account);

    public static async Task RunAsync()
    {
        var port = Environment.GetEnvironmentVariable("AADE_TEST_CLAMD_PORT");
        var builder = WebApplication.CreateBuilder();
        builder.Configuration.Sources.Clear();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 0));
        builder.Services.AddAadeDefense(new()
        {
            SignInsPerAccount = 1, RequestsPerIp = 7,
            ClamAvPort = port == null ? 3310 : int.Parse(port)
        });
        await using var app = builder.Build();
        app.UseAadeDefense();
        app.UseAadeGuard(new PublicRoute("POST", "/session"), new PublicRoute("POST", "/file"),
            new PublicRoute("GET", "/ping"));
        int attempts = 0;
        app.MapPost("/session", (SignIn input) =>
        {
            Interlocked.Increment(ref attempts);
            return Results.Unauthorized();
        }).AllowAnonymous().LimitSignIns<SignIn>(s => s.Account);
        app.MapGet("/ping", () => Results.NoContent()).AllowAnonymous();
        var saved = new List<byte[]>();
        app.MapScannedUpload("/file", (_, bytes) =>
        {
            saved.Add(bytes.ToArray());
            return Task.FromResult(Results.NoContent());
        }).AllowAnonymous();

        await app.StartAsync();
        using var client = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
        {
            BaseAddress = new Uri(app.Urls.Single()),
            Timeout = TimeSpan.FromSeconds(15)
        };
        using var first = await client.PostAsJsonAsync("/session", new SignIn("fixture"));
        using var second = await client.PostAsJsonAsync("/session", new SignIn("Fixture"));
        if ((int)first.StatusCode != 401 || (int)second.StatusCode != 429 ||
            second.Headers.RetryAfter == null || attempts != 1)
            throw new InvalidOperationException("Sign-in budget failed.");
        Console.WriteLine("PASS Published package limited a repeat sign-in before the handler");
        int sent = 2;
        if (port != null)
        {
            async Task Upload(string text, int status)
            {
                using var content = new ByteArrayContent(Encoding.UTF8.GetBytes(text));
                content.Headers.ContentType = new("application/octet-stream");
                using var result = await client.PostAsync("/file", content);
                sent++;
                if ((int)result.StatusCode != status)
                    throw new InvalidOperationException($"Expected HTTP {status}, received {(int)result.StatusCode}.");
            }
            await Upload("AADE harmless scanner integration marker 2026", 422);
            await Upload("ordinary sample document", 204);
            if (saved.Count != 1 || Encoding.UTF8.GetString(saved[0]) != "ordinary sample document")
                throw new InvalidOperationException("Unexpected storage effects.");
            Console.WriteLine("PASS Real ClamAV blocked the harmless marker and delivered only the clean sample");
        }
        while (sent++ < 7)
        {
            using var ping = await client.GetAsync("/ping");
            if ((int)ping.StatusCode != 204) throw new InvalidOperationException("Unexpected early throttle.");
        }
        using var limited = await client.GetAsync("/ping");
        if ((int)limited.StatusCode != 429 || limited.Headers.RetryAfter == null)
            throw new InvalidOperationException("Traffic budget failed.");
        Console.WriteLine("PASS Published package rejected excess traffic on loopback Kestrel");
        await app.StopAsync();
    }
}
