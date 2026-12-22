using System.Text;
using System.Text.Json;

namespace Aade.Authorization.Testing;

public enum BaselineChange { Missing, Changed, Added }
public sealed record ScenarioChange(string TestId, BaselineChange Kind, AuthorizationPair? Approved, AuthorizationPair? Current);

public sealed class AuthorizationReport
{
    public int SchemaVersion => 1;
    public IReadOnlyList<ScenarioResult> Scenarios { get; }
    public bool BaselineCompared { get; }
    public IReadOnlyList<ScenarioChange> Changes { get; }
    public int Verified { get; }
    public int BehaviorMatched { get; }
    public int Failed => Scenarios.Count - Verified - BehaviorMatched;
    public bool Passed { get; }

    internal AuthorizationReport(ScenarioResult[] results, AuthorizationBaseline? baseline)
    {
        Scenarios = Array.AsReadOnly(results);
        BaselineCompared = baseline is not null;
        var approved = baseline?.Scenarios.ToDictionary(s => s.TestId, StringComparer.Ordinal);
        List<ScenarioChange> changes = [];
        foreach (var scenario in results)
        {
            switch (scenario.Result.Verdict)
            {
                case PairVerdict.Verified: Verified++; break;
                case PairVerdict.BehaviorMatched: BehaviorMatched++; break;
            }
            if (approved is null) continue;
            var current = scenario.Expected;
            if (!approved.Remove(current.TestId, out var previous))
                changes.Add(new(current.TestId, BaselineChange.Added, null, current));
            else if (previous != current)
                changes.Add(new(current.TestId, BaselineChange.Changed, previous, current));
        }
        if (approved is { Count: > 0 })
        {
            foreach (var missing in approved.Values)
                changes.Add(new(missing.TestId, BaselineChange.Missing, missing, null));
            // Current scenarios are already sorted by ID. Only missing entries can disturb that order.
            changes.Sort(static (a, b) => StringComparer.Ordinal.Compare(a.TestId, b.TestId));
        }
        Changes = changes.AsReadOnly();
        Passed = results.Length > 0 && Failed == 0 && changes.TrueForAll(c => c.Kind == BaselineChange.Added);
    }

    public string ToJson() => JsonSerializer.Serialize(this, AuthorizationBaseline.Json);
    public string ToHtml() => HtmlReport.Render(this);

    public string Summary()
    {
        var text = new StringBuilder()
            .AppendLine($"AADE | {(Passed ? "PASS" : "FAIL")} | {Scenarios.Count} scenarios | {Verified} verified | {BehaviorMatched} behavior only | {Failed} failed");
        if (Scenarios.Count == 0) text.AppendLine("No authorization scenarios were recorded.");
        if (BaselineCompared) text.AppendLine($"Baseline changes: {Changes.Count}");
        foreach (var change in Changes) text.AppendLine($"  {change.Kind} | {change.TestId}");
        if (Failed > 0)
            foreach (var scenario in Scenarios)
                if (!scenario.Result.Passed) text.AppendLine($"  {scenario.Result.Message}");
        return text.ToString().TrimEnd();
    }

    public void EnsurePassed()
    {
        if (!Passed) throw new InvalidOperationException(Summary());
    }

    /// <summary>Create a candidate for human review. This never modifies the approved file.</summary>
    public AuthorizationBaseline CreateBaseline()
    {
        EnsurePassed();
        return new(Scenarios.Select(s => s.Expected).ToArray());
    }

    public static string DefaultDirectory => Path.Combine(AppContext.BaseDirectory, "TestResults", "aade");

    /// <summary>Use a separate directory per concurrent suite. Files are replaced individually.</summary>
    public void WriteTo(string? directory = null)
    {
        var output = Directory.CreateDirectory(directory ?? DefaultDirectory).FullName;
        void Write(string name, Action<Stream> write)
        {
            var path = Path.Combine(output, name);
            var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                using (var stream = File.Create(temp)) write(stream);
                File.Move(temp, path, overwrite: true);
            }
            finally { File.Delete(temp); }
        }
        // summary.txt marks a completed set. Retire stale results for both
        // browser and machine readers without masking the original write error.
        bool jsonReplaced = false;
        try
        {
            File.Delete(Path.Combine(output, "summary.txt"));
            Write("report.json", stream => JsonSerializer.Serialize(stream, this, AuthorizationBaseline.Json));
            jsonReplaced = true;
            Write("index.html", stream =>
            {
                using var writer = new StreamWriter(stream);
                HtmlReport.Write(this, writer);
            });
        }
        catch
        {
            var previous = Path.Combine(output, $"previous-{Guid.NewGuid():N}");
            Retire("index.html");
            if (!jsonReplaced) Retire("report.json");
            throw;

            void Retire(string name)
            {
                var path = Path.Combine(output, name);
                if (!File.Exists(path)) return;
                try { File.Move(path, previous + Path.GetExtension(name)); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
        Write("summary.txt", stream =>
        {
            using var writer = new StreamWriter(stream);
            writer.Write(Summary());
        });
    }
}
