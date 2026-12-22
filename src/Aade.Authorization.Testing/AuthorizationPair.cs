using System.Buffers;
using System.Runtime.CompilerServices;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http;
#if NET10_0_OR_GREATER
using Microsoft.AspNetCore.TestHost;
#endif

namespace Aade.Authorization.Testing;

/// <summary>Send one in-process request. TestServer.SendAsync matches this signature.</summary>
public delegate Task<HttpContext> AuthorizationSender(Action<HttpContext> arrange, CancellationToken cancellationToken);

/// <summary>Require a forbid (403 or an explicit 404) or an authentication challenge (401 or 302).</summary>
public sealed record AuthorizationPair(
    string TestId, string Method, string RouteTemplate, int AllowedStatus, string? DeniedBy = null)
{
    public int DeniedStatus { get; init; } = StatusCodes.Status403Forbidden;
    public string? LoginPath { get; init; }

    /// <summary>Compare the arranged PathBase and Path exactly, without recording their values.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool RequireSamePath { get; init; }

    /// <summary>Recorded by AuthorizationSuite.CheckWriteAsync to prevent dropping state checks silently.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool VerifyWrite { get; init; }

    internal string Expectation => DeniedStatus switch
    {
        401 => "authentication challenge",
        302 => $"login challenge to {LoginPath}",
        _ => DeniedBy ?? "policy forbid"
    };

    private static readonly SearchValues<char> MethodCharacters =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-");

    internal static bool ValidMethod(string? method) => method is { Length: > 0 and <= 32 }
        && !method.AsSpan().ContainsAnyExcept(MethodCharacters);

    internal static bool ValidRoute(string? route)
    {
        if (string.IsNullOrWhiteSpace(route) || route.Length > 1024) return false;
        foreach (var c in route)
            if (char.IsControl(c)) return false;
        return true;
    }

    internal void Validate()
    {
        if (VerifyWrite && !RequireSamePath)
            throw new ArgumentException("Write checks require both requests to target the same path.");
        if (!DecisionProbe.ValidId(TestId) || (DeniedBy is not null && !DecisionProbe.ValidId(DeniedBy)) ||
            !ValidMethod(Method) || !ValidRoute(RouteTemplate) ||
            AllowedStatus is < 200 or > 299)
            throw new ArgumentException("Supply public IDs, a method, a route template and a 2xx allowed status.");
        if (DeniedStatus is not (401 or 403 or 404 or 302) || (DeniedStatus is not (403 or 404) && DeniedBy != null))
            throw new ArgumentException("Expect 401, 302, 403 or 404. Only a 403 or 404 forbid can name a denial handler.");
        if (DeniedStatus == 302 ? !LoginRedirect.ValidPath(LoginPath) : LoginPath != null)
            throw new ArgumentException("Supply a public, root-relative LoginPath without a query or fragment only for a 302 challenge.");
    }
}

public enum PairVerdict { BehaviorMatched, Verified, AllowedCaseFailed, DeniedCaseFailed, CoverageLost, Inconclusive, WriteMismatch }

public sealed record PairResult(PairVerdict Verdict, int AllowedStatus, int DeniedStatus,
    DecisionComparison? Denial, string Message)
{
    public bool Passed => Verdict is PairVerdict.Verified or PairVerdict.BehaviorMatched;

    /// <summary>Fail an ordinary test without requiring a runner extension.</summary>
    public void EnsurePassed()
    {
        if (!Passed) throw new InvalidOperationException(Message);
    }
}

public static class AuthorizationPairExtensions
{
#if NET10_0_OR_GREATER
    public static Task<PairResult> CheckAuthorizationAsync(this TestServer server,
        AuthorizationPair expected, Action<HttpContext> allowed, Action<HttpContext> denied,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(server);
        return CheckAuthorizationAsync(server.SendAsync, expected, allowed, denied, cancellationToken);
    }
#endif

    /// <summary>Run two finite, independently arranged requests. The caller owns database isolation.</summary>
    public static Task<PairResult> CheckAuthorizationAsync(this AuthorizationSender send,
        AuthorizationPair expected, Action<HttpContext> allowed, Action<HttpContext> denied,
        CancellationToken cancellationToken = default) =>
        CheckCoreAsync(send, expected, allowed, denied, null, cancellationToken);

    internal static async Task<PairResult> CheckCoreAsync(AuthorizationSender send,
        AuthorizationPair expected, Action<HttpContext> allowed, Action<HttpContext> denied,
        Func<CancellationToken, Task>? afterAllowed, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(send);
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(allowed);
        ArgumentNullException.ThrowIfNull(denied);
        expected.Validate();
        if (expected.VerifyWrite != (afterAllowed != null))
            throw new ArgumentException("Use AuthorizationSuite.CheckWriteAsync for write checks.", nameof(expected));
        if (send.GetInvocationList().Length != 1)
            throw new ArgumentException("Supply one sender per authorization pair.", nameof(send));
        RequireSynchronous(allowed, nameof(allowed));
        RequireSynchronous(denied, nameof(denied));
        (string? Base, string? Path) allowedPath = default;
        bool pathMismatch = false;

        async ValueTask<(DecisionProbe Probe, int Status)> Send(string variant, Action<HttpContext> arrange)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var probe = new DecisionProbe(expected.TestId, variant)
            {
                LoginPath = variant == "denied" ? expected.LoginPath : null,
                CaptureControl = variant == "denied" && expected.DeniedBy != null
            };
            int arranged = 0;
            var response = await send(context =>
            {
                // A retry must neither repeat fixture side effects nor reuse the first decision.
                if (Interlocked.Exchange(ref arranged, 1) != 0)
                {
                    probe.Invalidate();
                    throw new InvalidOperationException("Arrange each authorization request exactly once.");
                }
                arrange(context);
                if (expected.RequireSamePath)
                {
                    var path = (context.Request.PathBase.Value, context.Request.Path.Value);
                    if (variant == "allowed") allowedPath = path;
                    else pathMismatch = allowedPath != path;
                }
                probe.Attach(context);
            }, cancellationToken);
            await using (var body = response.Response.Body)
                await body.CopyToAsync(Stream.Null, cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            if (probe.LoginPath != null) probe.CheckRedirect(response.Response.Headers);
            return (probe, response.Response.StatusCode);
        }

        var positive = await Send("allowed", allowed);
        if (afterAllowed != null) await afterAllowed(cancellationToken);
        var negative = await Send("denied", denied);
        var evidence = expected.DeniedBy is { } control
            ? negative.Probe.Compare(new(expected.TestId, expected.Method, expected.RouteTemplate, "denied", control),
                expected.DeniedStatus, negative.Status)
            : null;
        PairResult Result(PairVerdict verdict, string detail) => new(verdict, positive.Status, negative.Status, evidence,
            $"{expected.TestId} [{verdict}] allowed HTTP {positive.Status} (expected {expected.AllowedStatus}), " +
            $"denied HTTP {negative.Status} (expected {expected.DeniedStatus}). {detail}{(evidence is null ? "" : " ")}{evidence?.Message}");

        if (negative.Status != expected.DeniedStatus)
            return Result(PairVerdict.DeniedCaseFailed, "The denied case returned an unexpected status.");
        if (positive.Status != expected.AllowedStatus)
            return Result(PairVerdict.AllowedCaseFailed, "Check the allowed fixture before relying on this denial.");
        if (!positive.Probe.Matches(expected.Method, expected.RouteTemplate, positive.Status, PolicyOutcome.Success))
            return Result(PairVerdict.Inconclusive, positive.Probe.RouteHint(expected.RouteTemplate)
                ?? "Could not confirm a single allowed policy decision and forwarding on the expected method and route.");
        var outcome = expected.DeniedStatus is 403 or 404 ? PolicyOutcome.Forbid : PolicyOutcome.Challenge;
        if (!negative.Probe.Matches(expected.Method, expected.RouteTemplate, negative.Status, outcome))
            return Result(PairVerdict.Inconclusive, negative.Probe.RouteHint(expected.RouteTemplate)
                ?? (outcome == PolicyOutcome.Challenge
                    ? "Could not confirm an authentication challenge. Check recording, method, route and response handling."
                    : "Could not confirm a policy forbid. Check recording, method, route and response handling."));
        if (!positive.Probe.SameEndpointAs(negative.Probe))
            return Result(PairVerdict.Inconclusive, "The requests matched different endpoints with the same route template.");
        if (pathMismatch)
            return Result(PairVerdict.Inconclusive, "RequireSamePath expected identical request paths. Check PathBase and Path in the fixtures.");
        if (negative.Probe.RedirectMismatch)
            return Result(PairVerdict.DeniedCaseFailed, "Expected a same-origin redirect to the configured login path.");

        return evidence?.Verdict switch
        {
            null => Result(PairVerdict.BehaviorMatched, outcome == PolicyOutcome.Forbid
                ? "Matched the expected policy forbid." : $"Matched the expected {expected.Expectation}."),
            Verdict.Verified => Result(PairVerdict.Verified, "The pair matched."),
            Verdict.CoverageLost => Result(PairVerdict.CoverageLost, "The named denial changed."),
            _ => Result(PairVerdict.Inconclusive, "Could not verify the named denial.")
        };
    }

    internal static void RequireSynchronous(Delegate setup, string parameter)
    {
        // An async lambda converted to Action returns before setup finishes.
        foreach (var action in setup.GetInvocationList())
            if (action.Method.IsDefined(typeof(AsyncStateMachineAttribute), inherit: false))
                throw new ArgumentException("Await asynchronous setup before supplying a synchronous action.", parameter);
    }
}
