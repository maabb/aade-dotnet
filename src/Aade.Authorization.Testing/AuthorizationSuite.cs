using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http;
#if NET10_0_OR_GREATER
using Microsoft.AspNetCore.TestHost;
#endif

namespace Aade.Authorization.Testing;

/// <summary>Collects one run of a fixed set of authorization scenarios. Do not share between runs.</summary>
public sealed class AuthorizationSuite
{
    private readonly Dictionary<string, ScenarioResult?> scenarios = new(StringComparer.Ordinal);
    private readonly object gate = new();
    private bool closed;
    private int attempted;

#if NET10_0_OR_GREATER
    public Task<PairResult> CheckAsync(TestServer server, AuthorizationPair expected,
        Action<HttpContext> allowed, Action<HttpContext> denied, CancellationToken cancellationToken = default) =>
        CheckAsync((arrange, token) =>
        {
            ArgumentNullException.ThrowIfNull(server);
            return server.SendAsync(arrange, token);
        }, expected, allowed, denied, cancellationToken);
#endif

    public async Task<PairResult> CheckAsync(AuthorizationSender send, AuthorizationPair expected,
        Action<HttpContext> allowed, Action<HttpContext> denied, CancellationToken cancellationToken = default)
    {
        Reserve(expected);
        var result = await send.CheckAuthorizationAsync(expected, allowed, denied, cancellationToken);
        return Finish(expected, result);
    }

    /// <summary>Compare three independent, immutable snapshots of an isolated resource.
    /// The allowed request must cause the expected change and denial must leave the snapshot unchanged.</summary>
    public async Task<PairResult> CheckWriteAsync<T>(AuthorizationSender send, AuthorizationPair expected,
        Action<HttpContext> allowed, Action<HttpContext> denied,
        Func<CancellationToken, Task<T>> read, Func<T, T, bool> expectedChange,
        CancellationToken cancellationToken = default) where T : notnull
    {
        Reserve(expected);
        ArgumentNullException.ThrowIfNull(read);
        ArgumentNullException.ThrowIfNull(expectedChange);
        if (read.GetInvocationList().Length != 1 || expectedChange.GetInvocationList().Length != 1)
            throw new ArgumentException("Supply one snapshot reader and one transition predicate.");
        var definition = expected with { VerifyWrite = true, RequireSamePath = true };
        definition.Validate();

        async Task<T> Snapshot(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            var value = await read(token);
            token.ThrowIfCancellationRequested();
            return value ?? throw new InvalidOperationException("A write snapshot was missing.");
        }

        var before = await Snapshot(cancellationToken);
        T written = default!;
        var result = await AuthorizationPairExtensions.CheckCoreAsync(send, definition, allowed, denied,
            async token => { written = await Snapshot(token); }, cancellationToken);
        var final = await Snapshot(cancellationToken);
        var equality = EqualityComparer<T>.Default;
        var failure = !equality.Equals(written, final)
            ? "The observed state changed during the denied request."
            : equality.Equals(before, written) || !expectedChange(before, written)
                ? "The allowed request did not produce the expected state change."
                : null;
        if (failure != null)
        {
            result = result with
            {
                Verdict = PairVerdict.WriteMismatch,
                Message = $"{definition.TestId} [WriteMismatch] {failure} HTTP and policy evidence: {result.Message}"
            };
        }
        cancellationToken.ThrowIfCancellationRequested();
        return Finish(definition, result);
    }

    private void Reserve(AuthorizationPair expected)
    {
        lock (gate)
        {
            if (closed) throw new InvalidOperationException("Start a new suite for a new run.");
            // Count rejected definitions too. Catching a validation or duplicate ID exception
            // must not let a partial suite produce a passing baseline.
            attempted++;
            ArgumentNullException.ThrowIfNull(expected);
            // Only public IDs may be retained or included in duplicate diagnostics.
            if (!DecisionProbe.ValidId(expected.TestId))
                throw new ArgumentException("Supply a valid public scenario ID.", nameof(expected));
            if (!scenarios.TryAdd(expected.TestId, null))
                throw new InvalidOperationException($"Duplicate scenario ID {expected.TestId}.");
        }

    }

    private PairResult Finish(AuthorizationPair expected, PairResult result)
    {
        lock (gate) scenarios[expected.TestId] = new(expected, result);
        return result;
    }

    public AuthorizationReport Complete(AuthorizationBaseline? baseline = null)
    {
        lock (gate)
        {
            if (closed) throw new InvalidOperationException("The suite has already completed.");
            if (attempted != scenarios.Count || scenarios.Values.Any(s => s is null))
                throw new InvalidOperationException("Cannot complete a suite with rejected, unfinished or interrupted checks.");
            closed = true;
            var results = new ScenarioResult[scenarios.Count];
            scenarios.Values.CopyTo(results, 0);
            Array.Sort(results, static (a, b) => StringComparer.Ordinal.Compare(a.Expected.TestId, b.Expected.TestId));
            return new AuthorizationReport(results, baseline);
        }
    }
}

public sealed record ScenarioResult(AuthorizationPair Expected, PairResult Result);

/// <summary>Reviewed test expectations. Only stable, public labels and declared route templates belong here.</summary>
public sealed class AuthorizationBaseline
{
    private sealed record Document(int SchemaVersion, AuthorizationPair[] Scenarios);

    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.General)
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
#if NET10_0_OR_GREATER
        AllowDuplicateProperties = false,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
#endif
        Converters = { new JsonStringEnumConverter(allowIntegerValues: false) }
    };

    private readonly Document document;
    public IReadOnlyList<AuthorizationPair> Scenarios { get; }

    internal AuthorizationBaseline(AuthorizationPair[] entries)
    {
        if (entries.Length == 0)
            throw new ArgumentException("The baseline must contain at least one valid scenario.");
        var ids = new HashSet<string>(entries.Length, StringComparer.Ordinal);
        foreach (var entry in entries)
        {
            ArgumentNullException.ThrowIfNull(entry);
            entry.Validate();
            if (!ids.Add(entry.TestId)) throw new ArgumentException("Duplicate scenario IDs in baseline.");
        }
        document = new Document(1, entries);
        Scenarios = Array.AsReadOnly(entries);
    }

    public static AuthorizationBaseline Parse(string json)
    {
        var document = BaselineJson.Deserialize<Document>(json, Json);
        if (document is not { SchemaVersion: 1, Scenarios: not null })
            throw new JsonException("Expected an AADE schema version 1 baseline.");
        return new(document.Scenarios);
    }

    public static AuthorizationBaseline Load(string path) => Parse(BaselineJson.ReadFile(path));

    public string ToJson() => JsonSerializer.Serialize(document, Json);
}

internal static class BaselineJson
{
    internal static T? Deserialize<T>(string json, JsonSerializerOptions options)
    {
#if NET8_0
        // .NET 8's serializer would silently keep the last duplicate property.
        using var parsed = JsonDocument.Parse(json);
        RejectDuplicates(parsed.RootElement);
        static void RejectDuplicates(JsonElement element)
        {
            if (element.ValueKind == JsonValueKind.Array)
                foreach (var child in element.EnumerateArray()) RejectDuplicates(child);
            if (element.ValueKind != JsonValueKind.Object) return;
            var keys = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject())
            {
                // JsonDocument on .NET 8 defers decoding escaped names until Name is read.
                string name;
                try { name = property.Name; }
                catch (InvalidOperationException error)
                {
                    throw new JsonException("Invalid Unicode in a baseline property name.", error);
                }
                if (!keys.Add(name)) throw new JsonException("Duplicate baseline property.");
                RejectDuplicates(property.Value);
            }
        }
#endif
        return JsonSerializer.Deserialize<T>(json, options);
    }

    // StreamReader's BOM detection can switch back to a replacement decoder.
    // Match UTF-32 before UTF-16 because the little-endian preambles overlap.
    private static readonly Encoding[] FileEncodings =
    [
        new UTF8Encoding(true, true),
        new UTF32Encoding(false, true, true), new UTF32Encoding(true, true, true),
        new UnicodeEncoding(false, true, true), new UnicodeEncoding(true, true, true)
    ];

    internal static string ReadFile(string path)
    {
        ReadOnlySpan<byte> bytes = File.ReadAllBytes(path);
        foreach (var encoding in FileEncodings)
            if (bytes.StartsWith(encoding.Preamble))
                return encoding.GetString(bytes[encoding.Preamble.Length..]);
        return FileEncodings[0].GetString(bytes);
    }
}
