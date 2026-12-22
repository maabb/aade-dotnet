using System.Buffers;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Authorization.Policy;

namespace Aade.Authorization.Testing;

/// <summary>Stable, public identifier for the control supplying an explicit failure reason.</summary>
public interface INamedAuthorizationControl
{
    string ControlId { get; }
}

public enum Verdict { Verified, CoverageLost, BehaviorChanged, Inconclusive }
internal enum PolicyOutcome { Success, Forbid, Challenge }

public sealed record ExpectedDenial(string TestId, string Method, string RouteTemplate, string Variant, string ControlId)
{
    // The original single-request file uses PascalCase, unlike schema v1 suites.
    private static readonly JsonSerializerOptions Json = new(AuthorizationBaseline.Json) { PropertyNamingPolicy = null };

    public static ExpectedDenial Load(string path)
    {
        var expected = BaselineJson.Deserialize<ExpectedDenial>(BaselineJson.ReadFile(path), Json);
        if (expected is null || !DecisionProbe.ValidId(expected.TestId) || !DecisionProbe.ValidId(expected.Variant)
            || !DecisionProbe.ValidId(expected.ControlId) || !AuthorizationPair.ValidMethod(expected.Method)
            || !AuthorizationPair.ValidRoute(expected.RouteTemplate))
            throw new JsonException("Expected a complete single-request denial definition.");
        return expected;
    }
}

public sealed record DecisionComparison(Verdict Verdict, string Message)
{
    public string? ObservedControl { get; internal init; }
}

/// <summary>One probe per in-process test request. Attach while constructing the TestServer request.</summary>
public sealed class DecisionProbe(string testId, string variant)
{
    // Application middleware may replace or clear Items between authorization passes.
    private sealed record ProbeFeature(DecisionProbe Probe);
    private int attached;
    private int observations;
    private int provisionalStatus;
    private int finalStatus;
    private IFeatureCollection? startingFeatures;
    private int completedStatus;
    private int handlerStatus;
    private Decision? decision;

    private sealed record Decision(string Method, RouteEndpoint? Endpoint, PolicyOutcome Outcome, string? Control)
    {
        public string? Route => Endpoint?.RoutePattern.RawText;
    }

    internal bool SameEndpointAs(DecisionProbe other) =>
        Volatile.Read(ref decision)?.Endpoint is { } endpoint && ReferenceEquals(endpoint, Volatile.Read(ref other.decision)?.Endpoint);

    internal bool StillMatches(HttpContext context) =>
        Volatile.Read(ref decision) is { } seen && ReferenceEquals(context.GetEndpoint(), seen.Endpoint)
        && context.Request.Method == seen.Method;

    private LoginRedirect.RequestOrigin? loginOrigin;
    internal bool CaptureControl { get; init; } = true;
    internal string? LoginPath { get; init; }
    private volatile bool redirectMismatch;
    internal bool RedirectMismatch => redirectMismatch;

    internal void CheckRedirect(IHeaderDictionary headers)
    {
        if (LoginPath != null && !LoginRedirect.Matches(headers, LoginPath, loginOrigin)) redirectMismatch = true;
    }

    public void Attach(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (Interlocked.Exchange(ref attached, 1) != 0 || For(context) != null)
        {
            // A caller that catches a reuse error must not verify the previous request.
            Invalidate();
            throw new InvalidOperationException("Use one fresh probe per request.");
        }
        context.Features.Set(new ProbeFeature(this));
        if (LoginPath != null) loginOrigin = LoginRedirect.Origin(context.Request);
        context.Response.OnStarting(static state =>
        {
            var (probe, requestContext) = ((DecisionProbe, HttpContext))state;
            if (!probe.StillMatches(requestContext)) probe.Invalidate();
            // OnStarting is LIFO. Earlier registrations can still change the
            // method, endpoint, status or redirect after this callback.
            probe.startingFeatures = requestContext.Features;
            Volatile.Write(ref probe.finalStatus, requestContext.Response.StatusCode);
            return Task.CompletedTask;
        }, (this, context));
        context.Response.OnCompleted(static state =>
        {
            // A retained single-request probe only needs the committed status.
            var probe = (DecisionProbe)state;
            if (probe.startingFeatures is { } features)
            {
                probe.completedStatus = probe.CommittedStatus(features);
                Volatile.Write(ref probe.startingFeatures, null);
            }
            return Task.CompletedTask;
        }, this);
    }

    // TestServer can finish draining the body before OnCompleted runs. Both
    // paths must perform the same checks, without retaining the request later.
    private int CommittedStatus(IFeatureCollection features)
    {
        if (Volatile.Read(ref decision) is not { } seen ||
            features.Get<IHttpRequestFeature>()?.Method != seen.Method ||
            !ReferenceEquals(features.Get<IEndpointFeature>()?.Endpoint, seen.Endpoint) ||
            features.Get<IHttpResponseFeature>() is not { } response) return 0;
        // A custom sender may return a different response after the server commits.
        if (LoginPath != null) CheckRedirect(response.Headers);
        return response.StatusCode;
    }

    internal static DecisionProbe? For(HttpContext context) => context.Features.Get<ProbeFeature>()?.Probe;

    internal void Observe(HttpContext context, PolicyAuthorizationResult result, IReadOnlyDictionary<Type, string>? names)
    {
        Interlocked.Increment(ref observations);
        if (context.Response.HasStarted)
        {
            Invalidate();
            return;
        }
        // A silent handler cannot take credit for a status already set upstream.
        // A different provisional status is harmless if the handler replaces it.
        if ((result.Forbidden && context.Response.StatusCode is 403 or 404) ||
            (result.Challenged && context.Response.StatusCode is 401 or 302))
            provisionalStatus = context.Response.StatusCode;
        if (result.Challenged && LoginPath != null && LoginRedirect.Matches(context.Response.Headers, LoginPath, loginOrigin))
            Invalidate();
        string? control = null;
        try
        {
            if (CaptureControl && result.Forbidden
                && result.AuthorizationFailure is { } failure && SingleHandler(failure.FailureReasons) is { } handler)
            {
                if (names != null && names.TryGetValue(handler.GetType(), out var mapped))
                    control = mapped;
                else if (handler is INamedAuthorizationControl named)
                {
                    // A fallback label must not impersonate another handler's explicit mapping.
                    var id = named.ControlId;
                    if (ValidId(id) && names?.Values.Contains(id) != true) control = id;
                }
            }
        }
        catch (Exception)
        {
            // Diagnostic metadata must never change the application's authorization outcome.
            Invalidate();
            return;
        }
        var endpoint = context.GetEndpoint() as RouteEndpoint;
        var outcome = result.Succeeded ? PolicyOutcome.Success :
            result.Challenged ? PolicyOutcome.Challenge : PolicyOutcome.Forbid;
        Volatile.Write(ref decision, new Decision(context.Request.Method, endpoint, outcome, control));
    }

    private static IAuthorizationHandler? SingleHandler(IEnumerable<AuthorizationFailureReason> reasons)
    {
        using var iterator = reasons.GetEnumerator();
        if (!iterator.MoveNext()) return null;
        var first = iterator.Current;
        return iterator.MoveNext() ? null : first?.Handler;
    }

    // Preserve the status before any outer middleware rewrites it.
    internal void Complete(HttpContext context)
    {
        if (!StillMatches(context) || provisionalStatus == context.Response.StatusCode) Invalidate();
        if (LoginPath != null) CheckRedirect(context.Response.Headers);
        Volatile.Write(ref handlerStatus, context.Response.StatusCode);
    }

    internal string? RouteHint(string expected)
    {
        var actual = Volatile.Read(ref decision)?.Route;
        if (actual == null || actual == expected) return null;
        if (expected == "/" + actual) return "The matched MVC route template has no leading slash. Remove it from RouteTemplate only.";
        if (actual == "/" + expected) return "The matched route template starts with a slash. Include it in RouteTemplate.";
        return "Route template mismatch. Use RouteEndpoint.RoutePattern.RawText, including route parameters.";
    }

    internal void Invalidate() => Interlocked.Increment(ref observations);

    private static readonly SearchValues<char> IdCharacters =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-_");

    internal static bool ValidId(string? id) => id is { Length: > 0 and <= 100 }
        && !id.AsSpan().ContainsAnyExcept(IdCharacters);

    internal bool Matches(string method, string template, int status, PolicyOutcome? required = null) =>
        Volatile.Read(ref handlerStatus) == status && Volatile.Read(ref observations) == 1
        && status > 0 && Volatile.Read(ref finalStatus) == status
        && (Volatile.Read(ref startingFeatures) is { } features ? CommittedStatus(features) : completedStatus) == status
        && Volatile.Read(ref decision) is { } seen
        && (required == null || seen.Outcome == required)
        && !string.IsNullOrWhiteSpace(seen.Route) && seen.Route == template && seen.Method == method;

    public DecisionComparison Compare(ExpectedDenial expected) => Compare(expected, StatusCodes.Status403Forbidden);

    internal DecisionComparison Compare(ExpectedDenial expected, int expectedStatus, int? returnedStatus = null)
    {
        ArgumentNullException.ThrowIfNull(expected);
        var responseStatus = Volatile.Read(ref finalStatus);
        var seen = Volatile.Read(ref decision);
        if (seen is null || (returnedStatus.HasValue && returnedStatus != responseStatus)
            || !Matches(expected.Method, expected.RouteTemplate, responseStatus) || !ValidId(expected.ControlId)
            || !ValidId(testId) || !ValidId(variant) || testId != expected.TestId || variant != expected.Variant)
            return new(Verdict.Inconclusive, "Missing or ambiguous evidence for the approved test, route, method and variant.");

        if (responseStatus != expectedStatus)
            return new(Verdict.BehaviorChanged, $"{testId}: expected HTTP {expectedStatus} and observed HTTP {responseStatus}.");
        if (seen.Outcome != PolicyOutcome.Forbid || seen.Control is null)
            return new(Verdict.Inconclusive, $"{testId}: HTTP {responseStatus} has no unambiguous named policy denial.");
        if (seen.Control != expected.ControlId)
            return new(Verdict.CoverageLost, $"{testId}: expected denial from {expected.ControlId}. Observed denial from {seen.Control}. Check the fixture and earlier authorization decisions.") { ObservedControl = seen.Control };
        return new(Verdict.Verified, $"{testId}: observed HTTP {responseStatus} with denial from {seen.Control}.") { ObservedControl = seen.Control };
    }
}
