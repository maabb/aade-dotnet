using System.Security.Claims;
using System.Text.Encodings.Web;
using Aade.Authorization.Testing;
using Invoices;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Xunit;
using Xunit.Abstractions;

namespace Invoice.Tests;

public sealed class PairTests(ITestOutputHelper output)
{
    private static readonly AuthorizationPair Edit =
        new("OnlyOwnerEdits", "PUT", "/invoices/{id}", 204, DeniedBy: "invoice.owner") { RequireSamePath = true };

    [Fact]
    public async Task Same_status_different_denial()
    {
        // Stop on the first explicit failure, so a disabled account masks the ownership rule.
        await using var app = await Start(stopEarly: true);
        AuthorizationSender send = app.GetTestServer().SendAsync;

        var active = await send.CheckAuthorizationAsync(Edit, EditAs("Alice"), EditAs("Bob"));
        var disabled = await send.CheckAuthorizationAsync(Edit, EditAs("Alice"), EditAs("Bob", active: false));

        foreach (var result in new[] { active, disabled })
        {
            Assert.Equal((204, 403), (result.AllowedStatus, result.DeniedStatus));
            output.WriteLine($"{result.AllowedStatus} / {result.DeniedStatus} | {result.Verdict} | {result.Denial?.ObservedControl}");
        }
        Assert.Equal(PairVerdict.Verified, active.Verdict);
        Assert.Equal("invoice.owner", active.Denial?.ObservedControl);
        Assert.Equal(PairVerdict.CoverageLost, disabled.Verdict);
        Assert.Equal("account.active", disabled.Denial?.ObservedControl);
        Assert.Throws<InvalidOperationException>(disabled.EnsurePassed);
    }

    [Theory]
    [InlineData("normal", PairVerdict.Verified)]
    [InlineData("missing-write", PairVerdict.WriteMismatch)]
    [InlineData("extra-write", PairVerdict.WriteMismatch)]
    [InlineData("denied-write", PairVerdict.WriteMismatch)]
    public async Task Same_status_and_policy_can_hide_wrong_writes(string mode, PairVerdict verdict)
    {
        int revision = 0;
        await using var app = await Start(observe: context =>
        {
            if (context.User.Identity?.Name == "Alice")
                revision += mode switch { "missing-write" => 0, "extra-write" => 2, _ => 1 };
            else if (mode == "denied-write") revision++;
        });
        var suite = new AuthorizationSuite();
        var result = await suite.CheckWriteAsync(app.GetTestServer().SendAsync, Edit, EditAs("Alice"), EditAs("Bob"),
            _ => Task.FromResult((Owner: "secret-owner", Revision: revision)),
            (a, b) => b == (a.Owner, a.Revision + 1));
        Assert.Equal((204, 403), (result.AllowedStatus, result.DeniedStatus));
        Assert.Equal(Verdict.Verified, result.Denial?.Verdict);
        Assert.Equal(verdict, result.Verdict);
        var report = suite.Complete();
        Assert.DoesNotContain("secret-owner", report.ToJson() + report.ToHtml() + report.Summary());
        Assert.Contains("write check required", report.ToHtml());
        if (verdict == PairVerdict.WriteMismatch)
        {
            Assert.Throws<InvalidOperationException>(report.EnsurePassed);
            Assert.Throws<InvalidOperationException>(() => report.CreateBaseline());
            return;
        }

        var baseline = AuthorizationBaseline.Parse(report.CreateBaseline().ToJson());
        Assert.True(Assert.Single(baseline.Scenarios).VerifyWrite);
        var downgrade = new AuthorizationSuite();
        await downgrade.CheckAsync(app.GetTestServer().SendAsync, Edit, EditAs("Alice"), EditAs("Bob"));
        var changed = downgrade.Complete(baseline);
        Assert.False(changed.Passed);
        Assert.Equal(BaselineChange.Changed, Assert.Single(changed.Changes).Kind);
        await Assert.ThrowsAsync<ArgumentException>(() => new AuthorizationSuite().CheckAsync(
            app.GetTestServer().SendAsync, baseline.Scenarios[0], EditAs("Alice"), EditAs("Bob")));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public async Task Missing_snapshot_invalidates_the_run(int failAt)
    {
        int reads = 0, requests = 0;
        await using var app = await Start(observe: _ => requests++);
        var suite = new AuthorizationSuite();
        await Assert.ThrowsAsync<InvalidOperationException>(() => suite.CheckWriteAsync(
            app.GetTestServer().SendAsync, Edit, EditAs("Alice"), EditAs("Bob"),
            _ => Task.FromResult<string>(++reads == failAt ? null! : reads.ToString()), (_, _) => true));
        Assert.Equal(failAt - 1, requests);
        Assert.Throws<InvalidOperationException>(() => suite.Complete());
    }

    [Fact]
    public async Task Cancelled_snapshot_stops_before_denied_request()
    {
        int requests = 0;
        using var cancel = new CancellationTokenSource();
        await using var app = await Start(observe: _ => requests++);
        var suite = new AuthorizationSuite();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => suite.CheckWriteAsync(
            app.GetTestServer().SendAsync, Edit, EditAs("Alice"), EditAs("Bob"),
            _ => { if (requests == 1) cancel.Cancel(); return Task.FromResult(requests); },
            (_, _) => true, cancel.Token));
        Assert.Equal(1, requests);
        Assert.Throws<InvalidOperationException>(() => suite.Complete());
    }

    [Fact]
    public async Task Approved_invoice_suite()
    {
        await using var app = await Start();
        AuthorizationSender server = app.GetTestServer().SendAsync;
        var suite = new AuthorizationSuite();
        await suite.CheckAsync(server, Edit, EditAs("Alice"), EditAs("Bob"));
        await suite.CheckAsync(server, new("AdminOnly", "PUT", "/admin/{id}", 204),
            EditAs("Alice", path: "/admin/123"), EditAs("Bob", path: "/admin/123"));

        var report = suite.Complete(AuthorizationBaseline.Load(
            Path.Combine(AppContext.BaseDirectory, "authorization-baseline.json")));
        report.WriteTo();
        output.WriteLine(report.Summary());
        report.EnsurePassed();
        Assert.Equal(1, report.Verified);
        Assert.Equal(1, report.BehaviorMatched);
        Assert.Empty(report.Changes);
    }

    [Fact]
    public async Task Only_one_completion_can_publish_a_run_after_all_requests_finish()
    {
        await using var app = await Start();
        var suite = new AuthorizationSuite();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        AuthorizationSender send = async (arrange, token) =>
        {
            await release.Task.WaitAsync(token);
            return await app.GetTestServer().SendAsync(arrange, token);
        };
        var pending = suite.CheckAsync(send, Edit, EditAs("Alice"), EditAs("Bob"));
        try { Assert.Throws<InvalidOperationException>(() => suite.Complete()); }
        finally { release.SetResult(); }
        (await pending).EnsurePassed();
        var completions = await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => Task.Run(() =>
        {
            try { return suite.Complete(); }
            catch (InvalidOperationException) { return null; }
        })));
        var published = Assert.Single(completions.OfType<AuthorizationReport>());
        published.EnsurePassed();
        Assert.Equal(Edit, Assert.Single(published.CreateBaseline().Scenarios));
    }

    [Fact]
    public async Task Duplicate_id_during_an_inflight_check_does_not_issue_an_extra_write()
    {
        await using var app = await Start();
        var suite = new AuthorizationSuite();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int attempts = 0;
        AuthorizationSender send = async (arrange, token) =>
        {
            if (Interlocked.Increment(ref attempts) == 1) await release.Task.WaitAsync(token);
            return await app.GetTestServer().SendAsync(arrange, token);
        };
        var pending = suite.CheckAsync(send, Edit, EditAs("Alice"), EditAs("Bob"));
        try
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                suite.CheckAsync(send, Edit, EditAs("Alice"), EditAs("Bob")));
            Assert.Equal(1, attempts);
        }
        finally { release.SetResult(); }
        (await pending).EnsurePassed();
        Assert.Equal(2, attempts);
        Assert.Throws<InvalidOperationException>(() => suite.Complete());
    }

    [Theory]
    [InlineData(1, false)]
    [InlineData(2, false)]
    [InlineData(1, true)]
    [InlineData(2, true)]
    public async Task A_broken_response_stream_blocks_approval_and_stops_further_requests(int failAt, bool onDispose)
    {
        await using var app = await Start();
        var suite = new AuthorizationSuite();
        int attempts = 0;
        var broken = new BrokenBody(onDispose);
        AuthorizationSender send = async (arrange, token) =>
        {
            var original = await app.GetTestServer().SendAsync(arrange, token);
            if (++attempts != failAt) return original;
            await using var body = original.Response.Body;
            await body.CopyToAsync(Stream.Null, token);
            var response = new DefaultHttpContext();
            response.Response.StatusCode = original.Response.StatusCode;
            response.Response.Body = broken;
            return response;
        };
        var error = await Assert.ThrowsAsync<IOException>(() =>
            suite.CheckAsync(send, Edit, EditAs("Alice"), EditAs("Bob")));
        Assert.Equal(onDispose ? "dispose" : "read", error.Message);
        Assert.Equal(1, broken.Disposals);
        Assert.Equal(failAt, attempts);
        Assert.Throws<InvalidOperationException>(() => suite.Complete());
    }

    private sealed class BrokenBody(bool onDispose) : MemoryStream
    {
        public int Disposals { get; private set; }

        public override Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken) =>
            onDispose ? Task.CompletedTask : Task.FromException(new IOException("read"));

        public override ValueTask DisposeAsync()
        {
            Disposals++;
            Dispose();
            return onDispose ? ValueTask.FromException(new IOException("dispose")) : ValueTask.CompletedTask;
        }
    }

    [Fact]
    public async Task Concurrent_checks_keep_a_stable_order()
    {
        await using var app = await Start();
        AuthorizationSender server = app.GetTestServer().SendAsync;
        var suite = new AuthorizationSuite();
        await Task.WhenAll(Enumerable.Range(1, 10).Reverse().Select(i =>
            suite.CheckAsync(server, Edit with { TestId = $"case-{i:D2}" }, EditAs("Alice"), EditAs("Bob"))));
        var report = suite.Complete();
        Assert.Equal(10, report.Verified);
        Assert.Equal("case-01", report.Scenarios.First().Expected.TestId);
        var json = report.CreateBaseline().ToJson();
        Assert.Equal(json, AuthorizationBaseline.Parse(json).ToJson());
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            suite.CheckAsync(server, Edit, EditAs("Alice"), EditAs("Bob")));
    }

    [Fact]
    public async Task Large_mixed_report_preserves_counts_order_and_streamed_output()
    {
        await using var app = await Start();
        AuthorizationSender server = app.GetTestServer().SendAsync;
        var suite = new AuthorizationSuite();
        for (var i = 59; i >= 0; i--)
        {
            var pair = Edit with { TestId = $"case-{i:D2}", DeniedBy = i % 3 == 1 ? null : Edit.DeniedBy };
            await suite.CheckAsync(server, pair, EditAs("Alice"), EditAs(i % 3 == 2 ? "Alice" : "Bob"));
        }
        var baseline = AuthorizationBaseline.Parse("""
            {"schemaVersion":1,"scenarios":[
              {"testId":"case-01","method":"PUT","routeTemplate":"/old/{id}","allowedStatus":204,"deniedBy":null},
              {"testId":"case-01a","method":"PUT","routeTemplate":"/<old>/{id}","allowedStatus":204,"deniedBy":null}
            ]}
            """);
        var report = suite.Complete(baseline);
        Assert.Equal((20, 20, 20), (report.Verified, report.BehaviorMatched, report.Failed));
        Assert.False(report.Passed);
        Assert.Equal(61, report.Changes.Count);
        Assert.Equal(["case-00", "case-01", "case-01a", "case-02"], report.Changes.Take(4).Select(c => c.TestId));
        var html = report.ToHtml();
        Assert.Contains("&lt;old&gt;", html);
        var rows = html.Split("<details").Skip(1).ToArray();
        Assert.Equal(60, rows.Length);
        var order = Enumerable.Range(0, 60).OrderBy(i => i % 3 != 2).ToArray();
        for (var i = 0; i < rows.Length; i++)
            Assert.Contains($"<strong>case-{order[i]:D2}</strong>", rows[i]);

        var directory = Directory.CreateTempSubdirectory("aade-mixed-");
        try
        {
            report.WriteTo(directory.FullName);
            foreach (var (file, content) in new[] { ("index.html", html), ("report.json", report.ToJson()), ("summary.txt", report.Summary()) })
                Assert.Equal(System.Text.Encoding.UTF8.GetBytes(content), File.ReadAllBytes(Path.Combine(directory.FullName, file)));
            Assert.Empty(directory.GetFiles("*.tmp"));
        }
        finally { directory.Delete(recursive: true); }
    }

    [Fact]
    public async Task Rejected_duplicate_cannot_hide_an_unexecuted_definition()
    {
        await using var app = await Start();
        AuthorizationSender server = app.GetTestServer().SendAsync;
        var suite = new AuthorizationSuite();
        await suite.CheckAsync(server, Edit, EditAs("Alice"), EditAs("Bob"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => suite.CheckAsync(server,
            Edit with { DeniedBy = null }, EditAs("Alice"), EditAs("Bob")));
        Assert.Throws<InvalidOperationException>(() => suite.Complete());
    }

    [Fact]
    public async Task Invalid_definition_cannot_be_omitted_from_a_passing_baseline()
    {
        await using var app = await Start();
        AuthorizationSender server = app.GetTestServer().SendAsync;
        var suite = new AuthorizationSuite();
        await suite.CheckAsync(server, Edit, EditAs("Alice"), EditAs("Bob"));
        await Assert.ThrowsAsync<ArgumentException>(() => suite.CheckAsync(server,
            Edit with { TestId = "BadRoute", RouteTemplate = "" }, EditAs("Alice"), EditAs("Bob")));
        Assert.Throws<InvalidOperationException>(() => suite.Complete());
    }

    [Fact]
    public async Task Interrupted_check_cannot_be_lost_from_an_otherwise_green_suite()
    {
        await using var app = await Start();
        AuthorizationSender server = app.GetTestServer().SendAsync;
        var suite = new AuthorizationSuite();
        await suite.CheckAsync(server, Edit, EditAs("Alice"), EditAs("Bob"));
        await Assert.ThrowsAsync<OperationCanceledException>(() => suite.CheckAsync(server,
            Edit with { TestId = "cancelled" }, EditAs("Alice"), EditAs("Bob"), new CancellationToken(true)));
        Assert.Throws<InvalidOperationException>(() => suite.Complete());
    }

    [Fact]
    public async Task A_whitespace_only_route_change_is_visible_in_the_baseline_comparison()
    {
        await using var app = await Start();
        var suite = new AuthorizationSuite();
        await suite.CheckAsync(app.GetTestServer().SendAsync, Edit, EditAs("Alice"), EditAs("Bob"));
        var baseline = AuthorizationBaseline.Parse("""
            {"schemaVersion":1,"scenarios":[
              {"testId":"OnlyOwnerEdits","method":"PUT","routeTemplate":"/invoices/{id}  ",
               "allowedStatus":204,"deniedBy":"invoice.owner","requireSamePath":true}
            ]}
            """);
        var report = suite.Complete(baseline);
        Assert.False(report.Passed);
        Assert.Equal(0, report.Failed);
        Assert.Equal(BaselineChange.Changed, Assert.Single(report.Changes).Kind);
        var html = report.ToHtml();
        Assert.Contains("&quot;/invoices/{id}  &quot;", html);
        Assert.Contains("white-space:break-spaces", html);
    }

    [Fact]
    public async Task Removing_a_denial_requirement_is_a_regression_even_if_the_pair_passes()
    {
        await using var app = await Start();
        AuthorizationSender server = app.GetTestServer().SendAsync;
        var suite = new AuthorizationSuite();
        await suite.CheckAsync(server, Edit with { DeniedBy = null }, EditAs("Alice"), EditAs("Bob"));
        await suite.CheckAsync(server, Edit with { TestId = "NewCase" }, EditAs("Alice"), EditAs("Bob"));
        var report = suite.Complete(AuthorizationBaseline.Load(
            Path.Combine(AppContext.BaseDirectory, "authorization-baseline.json")));
        Assert.Equal(0, report.Failed);
        Assert.False(report.Passed);
        Assert.Equal([BaselineChange.Missing, BaselineChange.Added, BaselineChange.Changed],
            report.Changes.Select(c => c.Kind));
        Assert.Throws<InvalidOperationException>(() => report.CreateBaseline());
        Assert.Contains("Changed | OnlyOwnerEdits", Assert.Throws<InvalidOperationException>(report.EnsurePassed).Message);
    }

    [Fact]
    public async Task Owner_can_edit_but_another_active_user_cannot()
    {
        await using var app = await Start();
        var result = await AuthorizationPairExtensions.CheckAuthorizationAsync(app.GetTestServer().SendAsync, Edit,
            allowed: EditAs("Alice"), denied: EditAs("Bob"));

        output.WriteLine(result.Message);
        result.EnsurePassed();
        Assert.Equal(PairVerdict.Verified, result.Verdict);
        Assert.Equal(204, result.AllowedStatus);
        Assert.Equal(403, result.DeniedStatus);
        Assert.Contains("invoice.owner", result.Message);
        foreach (var secret in new[] { "Alice", "Bob", "Private", "123", "secret" })
            Assert.DoesNotContain(secret, result.ToString());
    }

    [Theory]
    [InlineData(false, Verdict.Inconclusive)]
    [InlineData(true, Verdict.CoverageLost)]
    public async Task Disabled_fixture_is_caught_even_when_the_denial_still_returns_403(bool stopEarly, Verdict reason)
    {
        await using var app = await Start(stopEarly);
        var result = await AuthorizationPairExtensions.CheckAuthorizationAsync(app.GetTestServer().SendAsync, Edit,
            EditAs("Alice", active: false), EditAs("Bob", active: false));
        output.WriteLine(result.Message);
        Assert.Equal(403, result.AllowedStatus);
        Assert.Equal(403, result.DeniedStatus);
        Assert.Equal(PairVerdict.AllowedCaseFailed, result.Verdict);
        Assert.Equal(reason, result.Denial?.Verdict);
        var error = Assert.Throws<InvalidOperationException>(result.EnsurePassed);
        Assert.Contains("allowed HTTP 403", error.Message);
    }

    [Fact]
    public async Task Unexpected_access_takes_priority_when_both_fixtures_are_wrong()
    {
        await using var app = await Start();
        var result = await AuthorizationPairExtensions.CheckAuthorizationAsync(app.GetTestServer().SendAsync, Edit, EditAs("Bob"), EditAs("Alice"));
        Assert.Equal(PairVerdict.DeniedCaseFailed, result.Verdict);
        Assert.Contains("denied HTTP 204", result.Message);
        Assert.False(result.Passed);
    }

    [Fact]
    public async Task Distinguishes_behavior_from_attribution()
    {
        await using var app = await Start(map: false);
        AuthorizationSender server = app.GetTestServer().SendAsync;
        var strict = await server.CheckAuthorizationAsync(Edit, EditAs("Alice"), EditAs("Bob"));
        Assert.Equal(PairVerdict.Inconclusive, strict.Verdict);
        Assert.False(strict.Passed);
        var behavior = await server.CheckAuthorizationAsync(Edit with { DeniedBy = null }, EditAs("Alice"), EditAs("Bob"));
        behavior.EnsurePassed();
        Assert.Equal(PairVerdict.BehaviorMatched, behavior.Verdict);
        Assert.Null(behavior.Denial);
    }

    [Fact]
    public async Task A_role_requirement_alone_does_not_name_a_denial()
    {
        await using var app = await Start();
        AuthorizationSender server = app.GetTestServer().SendAsync;
        var role = new AuthorizationPair("RoleCheck", "PUT", "/admin/{id}", 204);
        var behavior = await server.CheckAuthorizationAsync(role,
            EditAs("Alice", path: "/admin/123"), EditAs("Bob", path: "/admin/123"));
        Assert.Equal(PairVerdict.BehaviorMatched, behavior.Verdict);
        var strict = await server.CheckAuthorizationAsync(role with { DeniedBy = "invoice.owner" },
            EditAs("Alice", path: "/admin/123"), EditAs("Bob", path: "/admin/123"));
        Assert.Equal(PairVerdict.Inconclusive, strict.Verdict);
        Assert.Throws<InvalidOperationException>(strict.EnsurePassed);
    }

    [Fact]
    public async Task Rejects_wrong_route_method_and_missing_recording()
    {
        await using var app = await Start();
        await using var plain = await Start(record: false);
        AuthorizationSender server = app.GetTestServer().SendAsync;
        foreach (var result in new[] {
            await server.CheckAuthorizationAsync(Edit with { Method = "POST" }, EditAs("Alice"), EditAs("Bob")),
            await server.CheckAuthorizationAsync(Edit, EditAs("Alice", path: "/other/123"), EditAs("Bob")),
            await server.CheckAuthorizationAsync(Edit, EditAs("Alice"), EditAs("Bob", path: "/other/123")),
            await AuthorizationPairExtensions.CheckAuthorizationAsync(plain.GetTestServer().SendAsync, Edit, EditAs("Alice"), EditAs("Bob")) })
        {
            Assert.Equal(204, result.AllowedStatus);
            Assert.Equal(403, result.DeniedStatus);
            Assert.Equal(PairVerdict.Inconclusive, result.Verdict);
        }
    }

    [Fact]
    public async Task Concurrent_mixed_pairs_preserve_exact_counts_failures_and_identity()
    {
        await using var app = await Start(stopEarly: true);
        AuthorizationSender send = app.GetTestServer().SendAsync;
        var suite = new AuthorizationSuite();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var options = new ParallelOptions { MaxDegreeOfParallelism = 16, CancellationToken = timeout.Token };
        var outcomes = new[] { PairVerdict.Verified, PairVerdict.BehaviorMatched, PairVerdict.CoverageLost,
            PairVerdict.DeniedCaseFailed, PairVerdict.AllowedCaseFailed, PairVerdict.Inconclusive };
        await Parallel.ForEachAsync(Enumerable.Range(0, 300), options, async (index, token) =>
        {
            var outcome = outcomes[index % outcomes.Length];
            var pair = Edit with
            {
                TestId = $"mixed-{index:D3}",
                DeniedBy = outcome == PairVerdict.BehaviorMatched ? null : Edit.DeniedBy
            };
            var allowed = EditAs("Alice", active: outcome != PairVerdict.AllowedCaseFailed);
            var denied = outcome switch
            {
                PairVerdict.CoverageLost => EditAs("Bob", active: false),
                PairVerdict.DeniedCaseFailed => EditAs("Alice"),
                PairVerdict.Inconclusive => EditAs("Bob", path: "/invoices/another"),
                _ => EditAs("Bob")
            };
            var result = await suite.CheckAsync(send, pair, allowed, denied, token);
            Assert.Equal(outcome, result.Verdict);
            Assert.StartsWith(pair.TestId + " ", result.Message);
            if (outcome == PairVerdict.CoverageLost) Assert.Equal("account.active", result.Denial?.ObservedControl);
        });
        var report = suite.Complete();
        Assert.Equal((300, 50, 50, 200), (report.Scenarios.Count, report.Verified, report.BehaviorMatched, report.Failed));
        for (var index = 0; index < report.Scenarios.Count; index++)
        {
            Assert.Equal($"mixed-{index:D3}", report.Scenarios[index].Expected.TestId);
            Assert.Equal(outcomes[index % outcomes.Length], report.Scenarios[index].Result.Verdict);
        }
        Assert.Throws<InvalidOperationException>(() => report.CreateBaseline());
    }

    [Fact]
    public async Task Parallel_pairs_keep_their_own_evidence()
    {
        await using var app = await Start();
        AuthorizationSender server = app.GetTestServer().SendAsync;
        await Task.WhenAll(Enumerable.Range(0, 24).Select(async i =>
        {
            var changed = i % 2 == 1;
            var result = await server.CheckAuthorizationAsync(Edit with { TestId = $"pair-{i}" },
                EditAs("Alice"), changed ? EditAs("Alice", false) : EditAs("Bob"));
            Assert.Equal(changed ? PairVerdict.CoverageLost : PairVerdict.Verified, result.Verdict);
            Assert.Contains(changed ? "account.active" : "invoice.owner", result.Message);
            Assert.StartsWith($"pair-{i} ", result.Message);
        }));
    }

    [Fact]
    public async Task Invalid_metadata_and_cancellation_do_not_issue_requests()
    {
        await using var app = await Start();
        AuthorizationSender server = app.GetTestServer().SendAsync;
        void Unexpected(HttpContext _) => Assert.Fail("Unexpected request");
        await Assert.ThrowsAsync<ArgumentException>(() => server.CheckAuthorizationAsync(
            Edit with { DeniedBy = "private / value" }, Unexpected, Unexpected));
        await Assert.ThrowsAsync<OperationCanceledException>(() => server.CheckAuthorizationAsync(
            Edit, Unexpected, Unexpected, new CancellationToken(true)));
    }

    [Fact]
    public async Task Cancellation_during_final_body_cleanup_cannot_approve_a_suite()
    {
        await using var app = await Start();
        using var cancellation = new CancellationTokenSource();
        AuthorizationSender send = async (arrange, token) =>
        {
            var response = await app.GetTestServer().SendAsync(arrange, token);
            if (response.Response.StatusCode != 403) return response;
            await using var body = response.Response.Body;
            await body.CopyToAsync(Stream.Null, token);
            var result = new DefaultHttpContext();
            result.Response.StatusCode = 403;
            result.Response.Body = new CancelOnDispose(cancellation);
            return result;
        };
        var suite = new AuthorizationSuite();
        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            suite.CheckAsync(send, Edit, EditAs("Alice"), EditAs("Bob"), cancellation.Token));
        Assert.True(cancellation.IsCancellationRequested);
        Assert.Throws<InvalidOperationException>(() => suite.Complete());
    }

    private sealed class CancelOnDispose(CancellationTokenSource cancellation) : MemoryStream
    {
        public override ValueTask DisposeAsync()
        {
            cancellation.Cancel();
            return base.DisposeAsync();
        }
    }

    [Fact]
    public async Task An_async_void_fixture_is_rejected_before_either_request_runs()
    {
        await using var app = await Start();
        int sent = 0;
        AuthorizationSender send = (arrange, token) =>
        {
            sent++;
            return app.GetTestServer().SendAsync(arrange, token);
        };
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Action<HttpContext> denied = EditAs("Bob");
        denied += async context => await release.Task;
        try
        {
            var suite = new AuthorizationSuite();
            await Assert.ThrowsAsync<ArgumentException>(() => suite.CheckAsync(send, Edit, EditAs("Alice"), denied));
            Assert.Equal(0, sent);
            Assert.Throws<InvalidOperationException>(() => suite.Complete());
        }
        finally { release.SetResult(); }
    }

    [Fact]
    public async Task A_failed_negative_request_blocks_approval_and_a_fresh_suite_can_recover()
    {
        await using var app = await Start();
        var server = app.GetTestServer();
        var calls = 0;
        AuthorizationSender send = (arrange, token) => ++calls == 2
            ? Task.FromException<HttpContext>(new IOException("Request interrupted"))
            : server.SendAsync(arrange, token);
        var interrupted = new AuthorizationSuite();
        await Assert.ThrowsAsync<IOException>(() => interrupted.CheckAsync(send, Edit, EditAs("Alice"), EditAs("Bob")));
        Assert.Throws<InvalidOperationException>(() => interrupted.Complete());
        var retry = new AuthorizationSuite();
        await retry.CheckAsync(send, Edit, EditAs("Alice"), EditAs("Bob"));
        retry.Complete().EnsurePassed();
        Assert.Equal(4, calls);
    }

    [Fact]
    public async Task A_sender_retry_cannot_repeat_setup_or_reuse_evidence_after_a_second_attempt()
    {
        await using var app = await Start();
        var arrangements = 0;
        AuthorizationSender send = async (arrange, token) =>
        {
            var response = await app.GetTestServer().SendAsync(arrange, token);
            if (response.Response.StatusCode == 403)
            {
                // A retrying adapter falls back to its first response if setup fails.
                Assert.Throws<InvalidOperationException>(() => arrange(new DefaultHttpContext()));
            }
            return response;
        };
        var result = await send.CheckAuthorizationAsync(Edit, EditAs("Alice"), ctx =>
        {
            arrangements++;
            EditAs("Bob")(ctx);
        });
        Assert.Equal(PairVerdict.Inconclusive, result.Verdict);
        Assert.Equal(Verdict.Inconclusive, result.Denial?.Verdict);
        Assert.Equal(1, arrangements);
    }

    [Fact]
    public void Async_control_configuration_is_rejected_before_registration()
    {
        var services = new ServiceCollection();
        services.AddInvoicePolicy();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Action<ControlNames> configure = names => names.Map<AccountHandler>("account.active");
        configure += async names =>
        {
            await release.Task;
            names.Map<OwnershipHandler>("invoice.owner");
        };
        try
        {
            Assert.Throws<ArgumentException>(() => services.AddAadeTesting(configure));
            services.AddAadeTesting(names => names.Map<OwnershipHandler>("invoice.owner"));
        }
        finally { release.SetResult(); }
    }

    [Fact]
    public async Task A_multicast_sender_must_not_issue_partial_requests()
    {
        int sends = 0;
        AuthorizationSender send = (arrange, _) =>
        {
            sends++;
            var context = new DefaultHttpContext();
            arrange(context);
            return Task.FromResult<HttpContext>(context);
        };
        send += send;
        await Assert.ThrowsAsync<ArgumentException>(() => send.CheckAuthorizationAsync(Edit, EditAs("Alice"), EditAs("Bob")));
        Assert.Equal(0, sends);
    }

    [Fact]
    public async Task Sender_status_must_agree_with_named_denial_evidence()
    {
        await using var app = await Start();
        AuthorizationSender send = async (arrange, token) =>
        {
            var response = await app.GetTestServer().SendAsync(arrange, token);
            if (response.Response.StatusCode != 403) return response;
            var replacement = new DefaultHttpContext();
            replacement.Response.Body = response.Response.Body;
            replacement.Response.StatusCode = 200;
            return replacement;
        };
        var result = await send.CheckAuthorizationAsync(Edit, EditAs("Alice"), EditAs("Bob"));
        Assert.Equal(200, result.DeniedStatus);
        Assert.Equal(PairVerdict.DeniedCaseFailed, result.Verdict);
        Assert.Equal(Verdict.Inconclusive, result.Denial?.Verdict);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_late_start_callback_cannot_change_the_matched_request(bool replaceEndpoint)
    {
        await using var app = await Start();
        AuthorizationSender send = app.GetTestServer().SendAsync;
        var result = await send.CheckAuthorizationAsync(Edit, EditAs("Alice"), context =>
        {
            EditAs("Bob")(context);
            context.Response.OnStarting(() =>
            {
                if (replaceEndpoint) context.SetEndpoint(null);
                else context.Request.Method = "DELETE";
                return Task.CompletedTask;
            });
        });
        Assert.Equal((204, 403), (result.AllowedStatus, result.DeniedStatus));
        Assert.Equal(PairVerdict.Inconclusive, result.Verdict);
        Assert.Equal(Verdict.Inconclusive, result.Denial?.Verdict);
    }

    [Fact]
    public async Task Denial_evidence_must_agree_with_the_returned_response()
    {
        await using var app = await Start();
        AuthorizationSender send = app.GetTestServer().SendAsync;
        var result = await send.CheckAuthorizationAsync(Edit, EditAs("Alice"), ctx =>
        {
            EditAs("Bob")(ctx);
            ctx.Response.OnStarting(() =>
            {
                ctx.Response.StatusCode = 200;
                return Task.CompletedTask;
            });
        });
        Assert.Equal(200, result.DeniedStatus);
        Assert.Equal(PairVerdict.DeniedCaseFailed, result.Verdict);
        Assert.Equal(Verdict.Inconclusive, result.Denial?.Verdict);
    }

    [Fact]
    public async Task Clearing_application_items_cannot_hide_a_second_policy_decision()
    {
        await using var app = await Start(mode: "repeat-policy");
        AuthorizationSender send = app.GetTestServer().SendAsync;
        var result = await send.CheckAuthorizationAsync(Edit, EditAs("Alice"), EditAs("Bob"));
        Assert.Equal((204, 403), (result.AllowedStatus, result.DeniedStatus));
        Assert.Equal(PairVerdict.Inconclusive, result.Verdict);
    }

    [Theory]
    [InlineData(404, 403)]
    [InlineData(403, 404)]
    public async Task A_forbid_can_replace_a_different_provisional_status(int initial, int expected)
    {
        await using var app = await Start(custom: expected == 404);
        AuthorizationSender send = app.GetTestServer().SendAsync;
        var result = await send.CheckAuthorizationAsync(Edit with { DeniedStatus = expected }, EditAs("Alice"), ctx =>
        {
            EditAs("Bob")(ctx);
            ctx.Response.StatusCode = initial;
        });
        Assert.Equal((204, expected), (result.AllowedStatus, result.DeniedStatus));
        Assert.Equal(PairVerdict.Verified, result.Verdict);
    }

    [Fact]
    public async Task An_endpoint_swap_at_response_start_cannot_be_hidden_by_restoring_the_endpoint()
    {
        await using var app = await Start(mode: "started-on-other-endpoint");
        AuthorizationSender send = app.GetTestServer().SendAsync;
        var pair = Edit with { AllowedStatus = 200 };
        var result = await send.CheckAuthorizationAsync(pair, EditAs("Alice"), EditAs("Bob"));
        Assert.Equal((200, 403), (result.AllowedStatus, result.DeniedStatus));
        Assert.Equal(PairVerdict.Inconclusive, result.Verdict);
    }

    [Fact]
    public async Task A_completed_async_forward_with_a_response_body_can_be_verified()
    {
        await using var app = await Start();
        AuthorizationSender send = app.GetTestServer().SendAsync;
        var read = Edit with { AllowedStatus = 200, RouteTemplate = "/async/{id}" };
        var result = await send.CheckAuthorizationAsync(read,
            EditAs("Alice", path: "/async/123"), EditAs("Bob", path: "/async/123"));
        Assert.Equal(PairVerdict.Verified, result.Verdict);
        Assert.DoesNotContain("response-content", result.Message);
    }

    [Fact]
    public async Task Same_path_rejects_resource_drift_without_storing_the_resource()
    {
        await using var app = await Start();
        AuthorizationSender send = app.GetTestServer().SendAsync;
        var other = EditAs("Bob", path: "/invoices/private-id");
        var suite = new AuthorizationSuite();
        var result = await suite.CheckAsync(send, Edit, EditAs("Alice"), other);
        Assert.Equal(Verdict.Verified, result.Denial?.Verdict);
        Assert.Equal(PairVerdict.Inconclusive, result.Verdict);
        var report = suite.Complete();
        foreach (var text in new[] { report.Summary(), report.ToHtml(), report.ToJson() })
            Assert.DoesNotContain("private-id", text);
        Assert.Contains("RequireSamePath", report.Summary());

        var reviewed = new AuthorizationSuite();
        await reviewed.CheckAsync(send, Edit, EditAs("Alice"), EditAs("Bob"));
        var baseline = AuthorizationBaseline.Parse(reviewed.Complete().CreateBaseline().ToJson());
        var changed = new AuthorizationSuite();
        var relaxed = await changed.CheckAsync(send, Edit with { RequireSamePath = false }, EditAs("Alice"), other);
        relaxed.EnsurePassed();
        var diff = changed.Complete(baseline);
        Assert.False(diff.Passed);
        Assert.Equal(BaselineChange.Changed, Assert.Single(diff.Changes).Kind);
        Assert.Contains("same path required", diff.ToHtml());
    }

    [Fact]
    public async Task Identical_route_text_on_different_endpoints_cannot_verify_a_pair()
    {
        await using var app = await Start();
        static Action<HttpContext> OnHost(string actor, string host) => context =>
        {
            EditAs(actor, path: "/hosted/123")(context);
            context.Request.Host = new HostString(host);
        };
        AuthorizationSender send = app.GetTestServer().SendAsync;
        var result = await send.CheckAuthorizationAsync(Edit with { RouteTemplate = "/hosted/{id}" },
            OnHost("Alice", "first.test"), OnHost("Bob", "second.test"));
        Assert.Equal((204, 403), (result.AllowedStatus, result.DeniedStatus));
        Assert.Equal(PairVerdict.Inconclusive, result.Verdict);
        Assert.Contains("different endpoints", result.Message);
    }

    [Fact]
    public async Task Explicit_404_requires_a_policy_forbid_and_can_identify_the_handler()
    {
        await using var app = await Start(custom: true);
        AuthorizationSender server = app.GetTestServer().SendAsync;
        var hidden = Edit with { DeniedStatus = 404 };
        var result = await server.CheckAuthorizationAsync(hidden, EditAs("Alice"), EditAs("Bob"));
        Assert.Equal(PairVerdict.Verified, result.Verdict);
        Assert.Equal(404, result.DeniedStatus);
        Assert.Contains("HTTP 404", result.Denial!.Message);
        var missing = await server.CheckAuthorizationAsync(hidden, EditAs("Alice"), EditAs("Bob", path: "/missing"));
        Assert.Equal(404, missing.DeniedStatus);
        Assert.Equal(PairVerdict.Inconclusive, missing.Verdict);
        var downstream = await server.CheckAuthorizationAsync(hidden with { RouteTemplate = "/hidden/{id}", DeniedBy = null },
            EditAs("Alice", path: "/hidden/123"), EditAs("Bob", path: "/hidden/123"));
        Assert.Equal(404, downstream.DeniedStatus);
        Assert.Equal(PairVerdict.Inconclusive, downstream.Verdict);
    }

    [Fact]
    public async Task Custom_scoped_result_handler_still_controls_the_response()
    {
        await using var app = await Start(custom: true);
        AuthorizationSender server = app.GetTestServer().SendAsync;
        var result = await server.CheckAuthorizationAsync(Edit, EditAs("Alice"), EditAs("Bob"));
        Assert.Equal(404, result.DeniedStatus);
        Assert.Equal(PairVerdict.DeniedCaseFailed, result.Verdict);
        var ordinary = await app.GetTestServer().SendAsync(EditAs("Bob"));
        await using var body = ordinary.Response.Body;
        await body.CopyToAsync(Stream.Null);
        Assert.Equal(404, ordinary.Response.StatusCode);
    }

    [Fact]
    public void Rejects_ambiguous_registrations()
    {
        var services = new ServiceCollection();
        Assert.Throws<InvalidOperationException>(() => services.AddAadeTesting());
        services.AddInvoicePolicy();
        Assert.Throws<ArgumentException>(() => services.AddAadeTesting(names =>
            names.Map<AccountHandler>("same").Map<OwnershipHandler>("same")));
        services.AddAadeTesting();
        Assert.Throws<InvalidOperationException>(() => services.AddAadeTesting());
    }

    [Fact]
    public async Task Behavior_only_requires_a_policy_forbid_even_when_the_endpoint_returns_403()
    {
        await using var app = await Start();
        var pair = Edit with { RouteTemplate = "/downstream/{id}", DeniedBy = null };
        var result = await AuthorizationPairExtensions.CheckAuthorizationAsync(app.GetTestServer().SendAsync, pair,
            EditAs("Alice", path: "/downstream/123"), EditAs("Bob", path: "/downstream/123"));
        Assert.Equal((204, 403), (result.AllowedStatus, result.DeniedStatus));
        Assert.Equal(PairVerdict.Inconclusive, result.Verdict);
    }

    [Theory]
    [InlineData("short-circuit")]
    [InlineData("double-next")]
    [InlineData("rewritten")]
    [InlineData("masked-status")]
    [InlineData("masked-exception")]
    [InlineData("detached-next")]
    [InlineData("changed-endpoint")]
    [InlineData("restored-endpoint")]
    [InlineData("restored-method")]
    public async Task Allowed_status_alone_cannot_prove_the_handler_forwarded_the_request_once(string mode)
    {
        await using var app = await Start(mode: mode);
        var result = await AuthorizationPairExtensions.CheckAuthorizationAsync(app.GetTestServer().SendAsync, Edit, EditAs("Alice"), EditAs("Bob"));
        Assert.Equal((204, 403), (result.AllowedStatus, result.DeniedStatus));
        Assert.Equal(PairVerdict.Inconclusive, result.Verdict);
    }

    private sealed class MisleadingSuccess(string mode) : IAuthorizationMiddlewareResultHandler
    {
        public async Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult result)
        {
            if (!result.Succeeded) { context.Response.StatusCode = 403; return; }
            if (mode == "short-circuit") { context.Response.StatusCode = 204; return; }
            if (mode == "changed-endpoint") context.SetEndpoint(new Endpoint(
                ctx => { ctx.Response.StatusCode = 204; return Task.CompletedTask; }, null, "replacement"));
            if (mode == "detached-next") { _ = next(context); return; }
            var endpoint = context.GetEndpoint();
            var method = context.Request.Method;
            try { await next(context); }
            catch (InvalidOperationException) when (mode == "masked-exception") { }
            if (mode == "restored-endpoint") context.SetEndpoint(endpoint);
            if (mode == "restored-method") context.Request.Method = method;
            if (mode is "masked-status" or "masked-exception") context.Response.StatusCode = 204;
            if (mode == "double-next") await next(context);
            if (mode == "rewritten") context.Response.StatusCode = 409;
        }
    }

    private static Action<HttpContext> EditAs(string name, bool active = true, string path = "/invoices/123") => ctx =>
    {
        ctx.Request.Method = "PUT";
        ctx.Request.Path = path;
        ctx.Request.QueryString = new QueryString("?secret=private");
        ctx.Items["actor"] = new ClaimsPrincipal(new ClaimsIdentity([
            new Claim(ClaimTypes.Name, name), new Claim("active", active ? "yes" : "no"),
            new Claim(ClaimTypes.Role, path == "/admin/123" && name == "Alice" ? "admin" : "reader")], "fixture"));
    };

    private static async Task<WebApplication> Start(bool stopEarly = false, bool map = true,
        bool record = true, bool custom = false, string? mode = null, Action<HttpContext>? observe = null)
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseTestServer();
        builder.Services.AddAuthentication("fixture").AddScheme<AuthenticationSchemeOptions, FixtureAuth>("fixture", _ => { });
        builder.Services.AddInvoicePolicy();
        if (stopEarly) builder.Services.Configure<AuthorizationOptions>(o => o.InvokeHandlersAfterFailure = false);
        if (custom) builder.Services.AddScoped<IAuthorizationMiddlewareResultHandler>(_ => new HideForbidden());
        if (mode != null) builder.Services.AddSingleton<IAuthorizationMiddlewareResultHandler>(new MisleadingSuccess(mode));
        if (record) builder.Services.AddAadeTesting(names =>
        {
            if (map) names.Map<OwnershipHandler>("invoice.owner").Map<AccountHandler>("account.active");
        });

        var app = builder.Build();
        app.UseRouting();
        app.UseAuthentication();
        if (observe != null) app.Use((context, next) =>
        {
            observe(context);
            return next(context);
        });
        if (mode == "rewritten") app.Use(async (context, next) =>
        {
            await next(context);
            if (context.Response.StatusCode == 409) context.Response.StatusCode = 204;
        });
        app.UseAuthorization();
        if (mode == "repeat-policy")
        {
            app.Use((context, next) =>
            {
                context.Items.Clear();
                return next(context);
            });
            app.UseAuthorization();
        }
        if (mode == "started-on-other-endpoint")
            app.Use(async (context, next) =>
            {
                var original = context.GetEndpoint();
                context.SetEndpoint(new Endpoint(ctx => ctx.Response.WriteAsync("other"), null, "other"));
                try { await next(context); }
                finally { context.SetEndpoint(original); }
            });
        if (mode is "restored-endpoint" or "restored-method")
            app.Use((context, next) =>
            {
                if (mode == "restored-method") context.Request.Method = "DELETE";
                else context.SetEndpoint(new Endpoint(ctx =>
                {
                    ctx.Response.StatusCode = 204;
                    return Task.CompletedTask;
                }, null, "alternate endpoint"));
                return next(context);
            });
        app.MapPut("/downstream/{id}", (HttpContext context) =>
            Results.StatusCode(context.User.Identity!.Name == "Alice" ? 204 : 403)).RequireAuthorization();
        app.MapPut("/invoices/{id}", (HttpContext context) =>
        {
            if (mode == "masked-exception") throw new InvalidOperationException("fixture failure");
            context.Response.StatusCode = mode == "masked-status" ? 409 : 204;
            return mode == "detached-next" ? new TaskCompletionSource().Task : Task.CompletedTask;
        }).RequireAuthorization("edit");
        app.MapPut("/other/{id}", () => Results.NoContent()).RequireAuthorization("edit");
        app.MapPut("/async/{id}", async (HttpContext context) =>
        {
            await Task.Yield();
            await context.Response.WriteAsync("response-content");
            await Task.Yield();
        }).RequireAuthorization("edit");
        app.MapPut("/hidden/{id}", (HttpContext context) =>
            Results.StatusCode(context.User.Identity!.Name == "Alice" ? 204 : 404)).RequireAuthorization();
        foreach (var host in new[] { "first.test", "second.test" })
            app.MapPut("/hosted/{id}", () => Results.NoContent()).RequireHost(host).RequireAuthorization("edit");
        app.MapPut("/admin/{id}", () => Results.NoContent()).RequireAuthorization(p => p.RequireRole("admin"));
        await app.StartAsync();
        return app;
    }

    private sealed class FixtureAuth(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync() =>
            Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket((ClaimsPrincipal)Context.Items["actor"]!, Scheme.Name)));
    }

    private sealed class HideForbidden : IAuthorizationMiddlewareResultHandler
    {
        public Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult result)
        {
            if (result.Succeeded) return next(context);
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return Task.CompletedTask;
        }
    }
}
