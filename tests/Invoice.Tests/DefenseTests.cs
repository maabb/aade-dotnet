using Aade.Authorization.Guard;
using System.Buffers.Binary;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using Aade.Web.Defense;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Invoice.Tests;

public sealed class DefenseTests
{
    private sealed class Clock : TimeProvider
    {
        private long ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Interlocked.Read(ref ticks);
        public void Advance(int seconds) => Interlocked.Add(ref ticks, seconds * TimeSpan.TicksPerSecond);
    }

    private sealed record Login(string? User);

    private static WebApplication Create(DefenseOptions options, Clock? clock = null)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        if (clock != null) builder.Services.AddSingleton<TimeProvider>(clock);
        builder.Services.AddAadeDefense(options);
        var app = builder.Build();
        app.UseAadeDefense();
        return app;
    }

    [Fact, Trait("Category", "Unit")]
    public void Invalid_limits_and_duplicate_registration_fail_immediately()
    {
        var services = new ServiceCollection();
        foreach (var invalid in new DefenseOptions[] {
            new() { ConcurrentUploads = 0 }, new() { MaxConcurrentRequests = 0 },
            new() { SignInsPerAccount = 0 }, new() { MaxUploadBytes = int.MaxValue },
            new() { RequestWindow = TimeSpan.Zero }, new() { SignInWindow = TimeSpan.FromDays(1) },
            new() { ClamAvPort = -1 }, new() { ScanTimeout = TimeSpan.Zero } })
            Assert.Throws<ArgumentOutOfRangeException>(() => services.AddAadeDefense(invalid));
        services.AddAadeDefense();
        Assert.Throws<InvalidOperationException>(() => services.AddAadeDefense());
    }

    [Fact]
    public async Task Traffic_uses_peer_address_and_recovers_at_boundary()
    {
        var clock = new Clock();
        await using var app = Create(new() { RequestsPerIp = 1, RequestsPerWindow = 2 }, clock);
        Assert.Throws<InvalidOperationException>(() => app.UseAadeDefense());
        app.MapGet("/", () => Results.NoContent());
        await app.StartAsync();

        async Task<int> Request(string ip)
        {
            var response = await app.GetTestServer().SendAsync(c =>
            {
                c.Connection.RemoteIpAddress = IPAddress.Parse(ip);
                c.Request.Headers["X-Forwarded-For"] = ip;
                c.Request.Method = "GET";
                c.Request.Path = "/";
            });
            await response.Response.Body.CopyToAsync(Stream.Null);
            return response.Response.StatusCode;
        }
        Assert.Equal(204, await Request("192.0.2.1"));
        Assert.Equal(429, await Request("::ffff:192.0.2.1"));
        Assert.Equal(204, await Request("192.0.2.2"));
        clock.Advance(9);
        Assert.Equal(429, await Request("192.0.2.3"));
        clock.Advance(1);
        Assert.Equal(204, await Request("192.0.2.1"));
    }

    [Fact]
    public async Task Concurrent_work_survives_window_reset_and_releases_on_exception()
    {
        var clock = new Clock();
        await using var app = Create(new() { MaxConcurrentRequests = 1 }, clock);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        app.MapGet("/slow", async () =>
        {
            entered.SetResult();
            await resume.Task.WaitAsync(TimeSpan.FromSeconds(10));
            throw new InvalidOperationException("fixture");
        });
        app.MapGet("/", () => Results.NoContent());
        await app.StartAsync();
        using var client = app.GetTestClient();
        var first = client.GetAsync("/slow");
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        clock.Advance(15);
        using var rejected = await client.GetAsync("/");
        Assert.Equal(HttpStatusCode.TooManyRequests, rejected.StatusCode);
        resume.SetResult();
        await Assert.ThrowsAsync<InvalidOperationException>(() => first);
        using var recovered = await client.GetAsync("/");
        Assert.Equal(HttpStatusCode.NoContent, recovered.StatusCode);
    }

    [Fact]
    public async Task Sign_in_limits_are_shared_atomic_and_expire()
    {
        var clock = new Clock();
        await using var app = Create(new() { SignInsPerAccount = 2, SignInsPerIp = 3 }, clock);
        int calls = 0;
        foreach (var path in new[] { "/login", "/alternate" })
            app.MapPost(path, (Login input) =>
            {
                Interlocked.Increment(ref calls);
                return Results.NoContent();
            }).LimitSignIns<Login>(input => input.User);
        await app.StartAsync();
        using var client = app.GetTestClient();

        async Task<int> Attempt(string account, string path = "/login")
        {
            using var response = await client.PostAsJsonAsync(path, new Login(account));
            if ((int)response.StatusCode == 429)
            {
                Assert.Equal(TimeSpan.FromSeconds(60), response.Headers.RetryAfter?.Delta);
                Assert.True(response.Headers.CacheControl?.NoStore);
                Assert.Empty(await response.Content.ReadAsStringAsync());
            }
            return (int)response.StatusCode;
        }
        Assert.Equal(400, await Attempt(" "));
        Assert.Equal(400, await Attempt(new string('x', 257)));
        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Attempt("member")));
        Assert.Equal(2, results.Count(s => s == 204));
        Assert.Equal(6, results.Count(s => s == 429));
        Assert.Equal(429, await Attempt(" MEMBER ", "/alternate"));
        Assert.Equal(204, await Attempt("another"));
        Assert.Equal(429, await Attempt("third"));
        Assert.Equal(3, calls);
        clock.Advance(60);
        Assert.Equal(204, await Attempt("member"));
    }

    [Fact]
    public async Task Shared_account_limit_spans_sources_and_total_bounds_distinct_accounts()
    {
        await using var app = Create(new() { SignInsPerAccount = 1, SignInsPerWindow = 2 });
        app.Use((context, next) =>
        {
            // Synthetic peers in TestServer only.
            context.Connection.RemoteIpAddress = IPAddress.Parse(context.Request.Headers["TestPeer"].ToString());
            return next(context);
        });
        app.MapPost("/login", (Login input) => Results.NoContent()).LimitSignIns<Login>(s => s.User);
        await app.StartAsync();
        using var client = app.GetTestClient();
        async Task<int> Submit(string user, string address)
        {
            using var message = new HttpRequestMessage(HttpMethod.Post, "/login")
            {
                Content = JsonContent.Create(new Login(user))
            };
            message.Headers.Add("TestPeer", address);
            using var response = await client.SendAsync(message);
            return (int)response.StatusCode;
        }
        Assert.Equal(204, await Submit("one", "192.0.2.1"));
        Assert.Equal(429, await Submit("one", "192.0.2.2"));
        Assert.Equal(204, await Submit("two", "192.0.2.2"));
        Assert.Equal(429, await Submit("three", "192.0.2.3"));
    }

    [Fact]
    public async Task Duplicate_sign_in_filters_must_not_charge_one_attempt_twice()
    {
        await using var app = Create(new() { SignInsPerAccount = 1 });
        app.MapPost("/login", (Login input) => Results.NoContent())
            .LimitSignIns<Login>(login => login.User)
            .LimitSignIns<Login>(login => login.User);
        var error = Assert.Throws<InvalidOperationException>(() => app.ReviewAadeRoutes());
        Assert.Contains("LimitSignIns", error.Message);
    }

    [Fact]
    public async Task Multiple_account_selectors_are_rejected_before_binding()
    {
        await using var app = Create(new());
        Func<Login, string?> select = login => login.User;
        var route = app.MapPost("/login", (Login input) => Results.NoContent());
        Assert.Throws<ArgumentException>(() => route.LimitSignIns(select + select));
    }

    [Fact]
    public async Task Multiple_upload_callbacks_are_rejected_before_mapping()
    {
        await using var app = Create(new());
        Func<HttpContext, ReadOnlyMemory<byte>, Task<IResult>> save =
            (_, _) => Task.FromResult(Results.NoContent());
        Assert.Throws<ArgumentException>(() => app.MapScannedUpload("/file", save + save));
        Assert.Equal(0, app.ReviewAadeRoutes().EndpointCount);
    }

    [Fact]
    public async Task Invalid_login_binding_fails_on_endpoint_build()
    {
        await using var app = Create(new());
        app.MapPost("/login", () => "ok").LimitSignIns<Login>(login => login.User);
        Assert.Throws<InvalidOperationException>(() => app.ReviewAadeRoutes());
    }

    private static ByteArrayContent FileBody(byte[] bytes)
    {
        var content = new ByteArrayContent(bytes);
        content.Headers.ContentType = new("application/octet-stream");
        return content;
    }

    [Fact]
    public async Task Invalid_or_oversized_payloads_never_call_storage()
    {
        await using var app = Create(new() { MaxUploadBytes = 8 });
        app.MapScannedUpload("/file", (_, _) => throw new InvalidOperationException());
        await app.StartAsync();
        using var client = app.GetTestClient();
        using var empty = await client.PostAsync("/file", FileBody([]));
        using var big = await client.PostAsync("/file", FileBody(new byte[9]));
        using var text = await client.PostAsync("/file", new StringContent("text"));
        Assert.Equal(400, (int)empty.StatusCode);
        Assert.Equal(413, (int)big.StatusCode);
        Assert.Equal(415, (int)text.StatusCode);
    }

    private sealed class UnknownLength(byte[] bytes) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            stream.WriteAsync(bytes, 0, bytes.Length);
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    [Theory]
    [InlineData(0, 400)]
    [InlineData(8193, 503)]
    [InlineData(8194, 413)]
    public async Task Unknown_length_is_bounded_and_exact_limit_reaches_scanner(int length, int expected)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0)); // Reserve but do not listen.
        await using var app = Create(new() { MaxUploadBytes = 8193, ClamAvPort = ((IPEndPoint)socket.LocalEndPoint!).Port });
        app.MapScannedUpload("/file", (_, _) => throw new InvalidOperationException());
        await app.StartAsync();
        using var client = app.GetTestClient();
        using var content = new UnknownLength(new byte[length]);
        content.Headers.ContentType = new("application/octet-stream");
        using var result = await client.PostAsync("/file", content);
        Assert.Equal(expected, (int)result.StatusCode);
    }

    [Theory]
    [InlineData("stream: OK\0", 201)]
    [InlineData("stream: Fixture.Marker FOUND\0", 422)]
    [InlineData("stream: scan ERROR\0", 503)]
    [InlineData("stream: OK", 503)]
    [InlineData("unexpected\0", 503)]
    [InlineData("", 503)]
    public async Task Storage_requires_exact_clean_scanner_reply(string reply, int expected)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        await using var app = Create(new() { ClamAvPort = ((IPEndPoint)listener.LocalEndpoint).Port });
        byte[]? saved = null;
        int saves = 0;
        app.MapScannedUpload("/file", (_, bytes) =>
        {
            saves++;
            saved = bytes.ToArray();
            return Task.FromResult(Results.StatusCode(201));
        });
        await app.StartAsync();
        using var client = app.GetTestClient();
        var bytes = new byte[70000];
        bytes[^1] = 17;
        var upload = client.PostAsync("/file", FileBody(bytes));
        using var timer = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var scanner = await listener.AcceptTcpClientAsync(timer.Token);
        using var stream = scanner.GetStream();
        var command = new byte[10];
        await stream.ReadExactlyAsync(command, timer.Token);
        Assert.Equal("zINSTREAM\0", Encoding.ASCII.GetString(command));
        using var seen = new MemoryStream();
        var length = new byte[4];
        while (true)
        {
            await stream.ReadExactlyAsync(length, timer.Token);
            int count = BinaryPrimitives.ReadInt32BigEndian(length);
            if (count == 0) break;
            Assert.InRange(count, 1, 65536);
            var block = new byte[count];
            await stream.ReadExactlyAsync(block, timer.Token);
            seen.Write(block);
        }
        Assert.Equal(bytes, seen.ToArray());
        Assert.Null(saved);
        await stream.WriteAsync(Encoding.ASCII.GetBytes(reply), timer.Token);
        scanner.Client.Shutdown(SocketShutdown.Send);
        using var response = await upload;
        Assert.Equal(expected, (int)response.StatusCode);
        Assert.Equal(expected == 201 ? 1 : 0, saves);
        if (expected == 201) Assert.Equal(bytes, saved);
        else Assert.Null(saved);
        Assert.DoesNotContain("Fixture", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Slow_scanner_limits_parallel_uploads_and_recovers_capacity()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        await using var app = Create(new()
        {
            ClamAvPort = ((IPEndPoint)listener.LocalEndpoint).Port,
            ConcurrentUploads = 1,
            ScanTimeout = TimeSpan.FromSeconds(1)
        });
        app.MapScannedUpload("/file", (_, _) => throw new InvalidOperationException());
        await app.StartAsync();
        using var client = app.GetTestClient();
        var first = client.PostAsync("/file", FileBody([1]));
        using var scanner = await listener.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(5));
        using var rejected = await client.PostAsync("/file", FileBody([2]));
        Assert.Equal(429, (int)rejected.StatusCode);
        using var timedOut = await first;
        Assert.Equal(503, (int)timedOut.StatusCode);
        listener.Stop();
        using var unavailable = await client.PostAsync("/file", FileBody([3]));
        Assert.Equal(503, (int)unavailable.StatusCode);
    }
}
