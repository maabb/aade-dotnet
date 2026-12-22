using System.Text.Json;
using Aade.Authorization.Testing;
using Xunit;

namespace Invoice.Tests;

[Trait("Category", "Unit")]
public sealed class ReportUnitTests
{
    private const string Pair = """
        {"testId":"OnlyOwner","method":"PUT","routeTemplate":"/invoices/{id}","allowedStatus":204,"deniedBy":"invoice.owner"}
        """;
    private const string Valid = """{"schemaVersion":1,"scenarios":[""" + Pair + "]}";

    [Fact]
    public void Baseline_round_trips_all_declared_fields()
    {
        var accepted = AuthorizationBaseline.Parse(Valid);
        var pair = Assert.Single(AuthorizationBaseline.Parse(accepted.ToJson()).Scenarios);
        Assert.Equal(new AuthorizationPair("OnlyOwner", "PUT", "/invoices/{id}", 204, "invoice.owner"), pair);
        Assert.Equal(403, pair.DeniedStatus);
        Assert.Null(pair.LoginPath);
    }

    [Theory]
    [InlineData(401, "named", null)]
    [InlineData(302, "named", "/login")]
    [InlineData(302, null, null)]
    [InlineData(302, null, "//other.test/login")]
    [InlineData(302, null, "/login?private")]
    [InlineData(302, null, "/login/../admin")]
    [InlineData(401, null, "/login")]
    [InlineData(403, null, "/login")]
    [InlineData(404, null, "/login")]
    [InlineData(409, null, null)]
    public void Invalid_challenge_definitions_are_rejected(int deniedStatus, string? deniedBy, string? loginPath)
    {
        var pair = new
        {
            testId = "Test",
            method = "GET",
            routeTemplate = "/test",
            allowedStatus = 200,
            deniedStatus,
            deniedBy,
            loginPath
        };
        AssertInvalid(JsonSerializer.Serialize(new { schemaVersion = 1, scenarios = new[] { pair } }));
    }

    [Theory]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("{\"schemaVersion\":1,\"scenarios\":null}")]
    [InlineData("{\"schemaVersion\":1,\"scenarios\":[]}")]
    [InlineData("{\"schemaVersion\":1,\"scenarios\":[null]}")]
    [InlineData("{\"schemaVersion\":1,\"scenarios\":[{}]}")]
    public void Rejects_incomplete_input(string json) => AssertInvalid(json);

    [Theory]
    [InlineData("schemaVersion\":1", "schemaVersion\":2")]
    [InlineData("schemaVersion\":1", "schemaVersion\":1,\"schemaVersion\":1")]
    [InlineData("OnlyOwner", "invalid label")]
    [InlineData("OnlyOwner", "OnlyÖwner")]
    [InlineData("PUT", "PÜT")]
    [InlineData("PUT", "PUT2")]
    [InlineData("/invoices/{id}", "/invoices/\\u0085{id}")]
    [InlineData("PUT", "GET\\n")]
    [InlineData("204", "403")]
    [InlineData("invoice.owner", "bad name")]
    [InlineData("deniedBy", "deniedBY")]
    [InlineData("deniedBy", "denied\\ud800By")]
    [InlineData("invoice.owner", "invoice.\\udc00owner")]
    [InlineData("204", "204,\"denied\\u0053tatus\":401,\"deniedStatus\":403")]
    [InlineData("204", "204,\"requireSamePath\":\"true\"")]
    [InlineData("204", "2147483648")]
    [InlineData("204", "204.5")]
    [InlineData("204", "\"204\"")]
    [InlineData("204", "204,\"deniedStatus\":null")]
    [InlineData("204", "204,\"deniedStatus\":404,\"loginPath\":\"/signin\"")]
    [InlineData("204", "204,\"requireSamePath\":true,\"requireSamePath\":false")]
    [InlineData("/invoices/{id}", "")]
    public void Rejects_invalid_or_unrecognized_fields(string before, string after) =>
        AssertInvalid(Valid.Replace(before, after));

    [Theory]
    [InlineData("utf-8-no-bom")]
    [InlineData("utf-8")]
    [InlineData("utf-16")]
    [InlineData("utf-16BE")]
    [InlineData("utf-32")]
    [InlineData("utf-32BE")]
    public void Loading_corrupt_baseline_bytes_cannot_silently_change_an_approved_route(string encodingName)
    {
        var file = Path.GetTempFileName();
        try
        {
            var encoding = encodingName == "utf-8-no-bom" ? new System.Text.UTF8Encoding(false) : System.Text.Encoding.GetEncoding(encodingName);
            File.WriteAllText(file, Valid, encoding);
            Assert.Equal(AuthorizationBaseline.Parse(Valid).ToJson(), AuthorizationBaseline.Load(file).ToJson());
            var bytes = File.ReadAllBytes(file);
            var offset = encoding.GetPreamble().Length + encoding.GetByteCount(Valid[..Valid.IndexOf("invoices", StringComparison.Ordinal)]);
            // Insert an invalid UTF-8 byte, unpaired UTF-16 surrogate or out-of-range UTF-32 scalar.
            byte[] invalid = encodingName switch
            {
                "utf-8" or "utf-8-no-bom" => [0xff],
                "utf-16" => [0x00, 0xd8],
                "utf-16BE" => [0xd8, 0x00],
                _ => [0xff, 0xff, 0xff, 0xff]
            };
            invalid.CopyTo(bytes, offset);
            File.WriteAllBytes(file, bytes);
            Assert.Throws<System.Text.DecoderFallbackException>(() => AuthorizationBaseline.Load(file));
        }
        finally { File.Delete(file); }
    }

    [Fact]
    public void Definition_limits_are_enforced_before_baseline_approval()
    {
        string WithLengths(int id, int method, int route, int control) => Valid
            .Replace("OnlyOwner", new string('A', id))
            .Replace("PUT", new string('M', method))
            .Replace("/invoices/{id}", "/" + new string('r', route - 1))
            .Replace("invoice.owner", new string('x', control));
        var maximum = AuthorizationBaseline.Parse(WithLengths(100, 32, 1024, 100));
        Assert.Equal(maximum.ToJson(), AuthorizationBaseline.Parse(maximum.ToJson()).ToJson());
        AssertInvalid(WithLengths(101, 32, 1024, 100));
        AssertInvalid(WithLengths(100, 33, 1024, 100));
        AssertInvalid(WithLengths(100, 32, 1025, 100));
        AssertInvalid(WithLengths(100, 32, 1024, 101));
    }

    [Theory]
    [InlineData("PUT\n", "/invoices/{id}")]
    [InlineData("P UT", "/invoices/{id}")]
    [InlineData("PUT", " ")]
    [InlineData("PUT", "/invoices/\u0000{id}")]
    [InlineData("PUT", "/invoices/\u0085{id}")]
    public void Single_request_baselines_reject_invalid_methods_and_routes(string method, string route)
    {
        var file = Path.GetTempFileName();
        try
        {
            var definition = new ExpectedDenial("Edit", method, route, "denied", "invoice.owner");
            File.WriteAllText(file, JsonSerializer.Serialize(definition));
            Assert.Throws<JsonException>(() => ExpectedDenial.Load(file));
        }
        finally { File.Delete(file); }
    }

    [Fact]
    public void Rejects_duplicate_ids() => AssertInvalid(Valid.Replace(Pair, Pair + "," + Pair));

    [Fact]
    public async Task Repeated_invalid_ids_are_never_exposed_in_duplicate_diagnostics()
    {
        var suite = new AuthorizationSuite();
        var pair = new AuthorizationPair("invalid private label", "GET", "/test", 200);
        AuthorizationSender send = (_, _) => throw new InvalidOperationException("Unexpected request");
        for (var i = 0; i < 2; i++)
        {
            var error = await Assert.ThrowsAsync<ArgumentException>(() =>
                suite.CheckAsync(send, pair, _ => { }, _ => { }));
            Assert.DoesNotContain(pair.TestId, error.Message);
        }
        Assert.Throws<InvalidOperationException>(() => suite.Complete());
    }

    [Fact]
    public void Empty_suite_fails_and_cannot_be_approved()
    {
        var suite = new AuthorizationSuite();
        var report = suite.Complete();
        Assert.False(report.Passed);
        Assert.Contains("No authorization scenarios", report.Summary());
        Assert.Throws<InvalidOperationException>(report.EnsurePassed);
        Assert.Throws<InvalidOperationException>(() => report.CreateBaseline());
        Assert.Throws<InvalidOperationException>(() => suite.Complete());
    }

    [Fact]
    public void A_blocked_summary_refresh_must_retire_the_previous_html_and_json()
    {
        var directory = Directory.CreateTempSubdirectory("aade-summary-");
        try
        {
            var index = Path.Combine(directory.FullName, "index.html");
            File.WriteAllText(index, "<h1>Passed</h1>");
            var json = Path.Combine(directory.FullName, "report.json");
            const string previous = """{"passed":true}""";
            File.WriteAllText(json, previous);
            Directory.CreateDirectory(Path.Combine(directory.FullName, "summary.txt"));
            var report = new AuthorizationSuite().Complete();
            var error = Record.Exception(() => report.WriteTo(directory.FullName));
            Assert.True(error is IOException or UnauthorizedAccessException);
            Assert.False(File.Exists(index));
            Assert.False(File.Exists(json));
            Assert.Equal(previous, File.ReadAllText(Assert.Single(directory.GetFiles("previous-*.json")).FullName));
            Assert.Equal("<h1>Passed</h1>", File.ReadAllText(Assert.Single(directory.GetFiles("previous-*.html")).FullName));
            Directory.Delete(Path.Combine(directory.FullName, "summary.txt"));
            report.WriteTo(directory.FullName);
            Assert.Equal(report.ToHtml(), File.ReadAllText(index));
            Assert.Equal(report.ToJson(), File.ReadAllText(json));
        }
        finally { directory.Delete(recursive: true); }
    }

    [Fact]
    public void A_failed_json_refresh_cannot_leave_a_green_html_report()
    {
        var directory = Directory.CreateTempSubdirectory("aade-refresh-");
        try
        {
            var index = Path.Combine(directory.FullName, "index.html");
            File.WriteAllText(index, "<h1>Passed</h1>");
            File.WriteAllText(Path.Combine(directory.FullName, "summary.txt"), "AADE | PASS");
            Directory.CreateDirectory(Path.Combine(directory.FullName, "report.json"));
            var report = new AuthorizationSuite().Complete();
            var error = Record.Exception(() => report.WriteTo(directory.FullName));
            Assert.True(error is IOException or UnauthorizedAccessException);
            Assert.False(File.Exists(Path.Combine(directory.FullName, "summary.txt")));
            Assert.False(File.Exists(index));
            Assert.Equal("<h1>Passed</h1>", File.ReadAllText(Assert.Single(directory.GetFiles("previous-*.html")).FullName));
            Assert.Empty(directory.GetFiles("*.tmp"));
            Directory.Delete(Path.Combine(directory.FullName, "report.json"));
            report.WriteTo(directory.FullName);
            Assert.Equal(report.ToHtml(), File.ReadAllText(index));
            Assert.Equal(report.Summary(), File.ReadAllText(Path.Combine(directory.FullName, "summary.txt")));
        }
        finally { directory.Delete(recursive: true); }
    }

    [Fact]
    public void Interrupted_report_refresh_clears_a_previous_pass_and_cleans_up_temporary_files()
    {
        var directory = Directory.CreateTempSubdirectory("aade-report-");
        try
        {
            var summary = Path.Combine(directory.FullName, "summary.txt");
            File.WriteAllText(summary, "AADE | PASS");
            // Force the second replacement to fail even when running with elevated permissions.
            Directory.CreateDirectory(Path.Combine(directory.FullName, "index.html"));
            var report = new AuthorizationSuite().Complete();
            var error = Record.Exception(() => report.WriteTo(directory.FullName));
            Assert.True(error is IOException or UnauthorizedAccessException);
            Assert.False(File.Exists(summary));
            Assert.Empty(directory.GetFiles("*.tmp"));
        }
        finally { directory.Delete(recursive: true); }
    }

    [Fact]
    public void Reports_missing_scenarios_and_escapes_reviewed_templates()
    {
        var baseline = AuthorizationBaseline.Parse(Valid.Replace("invoices", "<script>unsafe</script>"));
        var report = new AuthorizationSuite().Complete(baseline);
        Assert.Equal(BaselineChange.Missing, Assert.Single(report.Changes).Kind);
        var html = report.ToHtml();
        Assert.DoesNotContain("<script>", html);
        Assert.Contains("&lt;script&gt;", html);
        Assert.Contains("Missing | OnlyOwner", report.Summary());
        using var document = JsonDocument.Parse(report.ToJson());
        var root = document.RootElement;
        Assert.False(root.GetProperty("passed").GetBoolean());
        Assert.Equal("Missing", root.GetProperty("changes")[0].GetProperty("kind").GetString());
    }

    [Theory]
    [InlineData(PairVerdict.Verified, true)]
    [InlineData(PairVerdict.BehaviorMatched, true)]
    [InlineData(PairVerdict.Inconclusive, false)]
    [InlineData(PairVerdict.AllowedCaseFailed, false)]
    [InlineData(PairVerdict.DeniedCaseFailed, false)]
    [InlineData(PairVerdict.CoverageLost, false)]
    public void Assertions_agree_with_verdict(PairVerdict verdict, bool passed)
    {
        var result = new PairResult(verdict, 204, 403, null, "test diagnostic");
        Assert.Equal(passed, result.Passed);
        if (passed) result.EnsurePassed();
        else Assert.Equal("test diagnostic", Assert.Throws<InvalidOperationException>(result.EnsurePassed).Message);
    }

    private static void AssertInvalid(string json)
    {
        var error = Record.Exception(() => AuthorizationBaseline.Parse(json));
        Assert.True(error is JsonException or ArgumentException, $"Unexpected result: {error}");
    }
}
