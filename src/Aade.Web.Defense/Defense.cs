using System.Diagnostics.Metrics;
using System.Globalization;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Aade.Web.Defense;

public sealed record DefenseOptions
{
    public int MaxConcurrentRequests { get; init; } = 128;
    public int RequestsPerWindow { get; init; } = 1200;
    public int RequestsPerIp { get; init; } = 60;
    public TimeSpan RequestWindow { get; init; } = TimeSpan.FromSeconds(10);
    public int SignInsPerWindow { get; init; } = 300;
    public int SignInsPerIp { get; init; } = 20;
    public int SignInsPerAccount { get; init; } = 5;
    public TimeSpan SignInWindow { get; init; } = TimeSpan.FromMinutes(1);
    public int ConcurrentUploads { get; init; } = 4;
    public int MaxUploadBytes { get; init; } = 4 * 1024 * 1024;
    public int ClamAvPort { get; init; } = 3310;
    public TimeSpan ScanTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan UploadTimeout { get; init; } = TimeSpan.FromSeconds(30);

    internal void Validate()
    {
        static bool Invalid(TimeSpan value) => value <= TimeSpan.Zero || value > TimeSpan.FromHours(1);
        if (MaxConcurrentRequests < 1 || RequestsPerWindow < 1 || RequestsPerIp < 1 ||
            SignInsPerWindow < 1 || SignInsPerIp < 1 || SignInsPerAccount < 1 ||
            ConcurrentUploads < 1 || MaxUploadBytes is < 1 or > 64 * 1024 * 1024 ||
            ClamAvPort is < 1 or > 65535 || Invalid(RequestWindow) || Invalid(SignInWindow) ||
            Invalid(ScanTimeout) || Invalid(UploadTimeout))
            throw new ArgumentOutOfRangeException(nameof(DefenseOptions),
                "Use positive limits, durations up to one hour, a valid port and at most 64 MiB per upload.");
    }
}

public static class DefenseExtensions
{
    private sealed class SignInLimit;

    public static IServiceCollection AddAadeDefense(this IServiceCollection services, DefenseOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        options ??= new();
        options.Validate();
        if (services.Any(s => s.ServiceType == typeof(DefenseState)))
            throw new InvalidOperationException("Register AddAadeDefense only once.");
        return services.AddSingleton(sp => new DefenseState(options, sp.GetService<TimeProvider>() ?? TimeProvider.System));
    }

    /// <summary>Install after trusted forwarded headers and before expensive application middleware.</summary>
    public static IApplicationBuilder UseAadeDefense(this IApplicationBuilder app)
    {
        var state = app.ApplicationServices.GetRequiredService<DefenseState>();
        if (!app.Properties.TryAdd("Aade.Web.Defense.Registered", true))
            throw new InvalidOperationException("Register UseAadeDefense only once.");
        return app.Use(next => async context =>
        {
            if (!state.Requests.TryEnter(context, null, out int retry))
            {
                Reject(context, "traffic", retry);
                return;
            }
            try { await next(context); }
            finally { state.Requests.Exit(); }
        });
    }

    /// <summary>Limit all attempts before credential verification. Select a canonical account ID, never a password.</summary>
    public static RouteHandlerBuilder LimitSignIns<T>(this RouteHandlerBuilder route, Func<T, string?> account)
    {
        ArgumentNullException.ThrowIfNull(account);
        if (account.GetInvocationList().Length != 1)
            throw new ArgumentException("Supply one account selector.", nameof(account));
        route.Add(endpoint =>
        {
            if (endpoint.Metadata.Any(item => item is SignInLimit))
                throw new InvalidOperationException("Apply LimitSignIns only once per endpoint.");
            endpoint.Metadata.Add(new SignInLimit());
        });
        return route.AddEndpointFilterFactory((factory, next) =>
        {
            var state = factory.ApplicationServices.GetRequiredService<DefenseState>();
            var parameters = factory.MethodInfo.GetParameters();
            int index = Array.FindIndex(parameters, p => p.ParameterType == typeof(T));
            if (index < 0 || index != Array.FindLastIndex(parameters, p => p.ParameterType == typeof(T)))
                throw new InvalidOperationException("LimitSignIns requires one matching login parameter.");
            return context =>
            {
                var key = context.Arguments[index] is T input ? account(input)?.Trim() : null;
                if (string.IsNullOrEmpty(key) || key.Length > 256)
                    return ValueTask.FromResult<object?>(Results.BadRequest());
                if (state.SignIns.TryEnter(context.HttpContext, key, out int retry))
                    return next(context);
                Reject(context.HttpContext, "sign_in", retry);
                return ValueTask.FromResult<object?>(Results.Empty);
            };
        });
    }

    internal static void Reject(HttpContext context, string reason, int retry)
    {
        context.Response.Headers.RetryAfter = retry.ToString(CultureInfo.InvariantCulture);
        Deny(context, reason, StatusCodes.Status429TooManyRequests);
    }

    private static readonly Meter Meter = new("Aade.Web.Defense");
    private static readonly Counter<long> Rejections = Meter.CreateCounter<long>("aade.defense.rejections");

    internal static void Deny(HttpContext context, string reason, int status)
    {
        context.Response.StatusCode = status;
        context.Response.Headers.CacheControl = "no-store";
        Rejections.Add(1, new KeyValuePair<string, object?>("reason", reason));
    }
}

internal sealed class DefenseState(DefenseOptions options, TimeProvider clock) : IDisposable
{
    internal DefenseOptions Options => options;
    internal Budget Requests { get; } = new(clock, options.RequestWindow, options.RequestsPerWindow,
        options.RequestsPerIp, options.MaxConcurrentRequests, 0);
    internal Budget SignIns { get; } = new(clock, options.SignInWindow, options.SignInsPerWindow,
        options.SignInsPerIp, 0, options.SignInsPerAccount);
    internal SemaphoreSlim Uploads { get; } = new(options.ConcurrentUploads, options.ConcurrentUploads);
    public void Dispose() => Uploads.Dispose();
}

// A single lock reserves all dimensions together. Only admitted requests create entries,
// so cardinality is bounded by the global window limit even with many new identities.
internal sealed class Budget(TimeProvider clock, TimeSpan window, int totalLimit, int ipLimit,
    int concurrencyLimit, int accountLimit)
{
    private readonly object gate = new();
    private readonly Dictionary<IPAddress, int> sources = new();
    private readonly Dictionary<string, int> accounts = new(StringComparer.OrdinalIgnoreCase);
    private long start = clock.GetTimestamp();
    private int admitted;
    private int active;

    internal bool TryEnter(HttpContext context, string? account, out int retry)
    {
        var ip = context.Connection.RemoteIpAddress ?? IPAddress.None;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        lock (gate)
        {
            var now = clock.GetTimestamp();
            var elapsed = clock.GetElapsedTime(start, now);
            if (elapsed >= window)
            {
                sources.Clear();
                accounts.Clear();
                admitted = 0;
                start = now;
                elapsed = TimeSpan.Zero;
            }
            retry = 1;
            if (concurrencyLimit > 0 && active >= concurrencyLimit) return false;
            int byIp = sources.GetValueOrDefault(ip);
            int byAccount = account == null ? 0 : accounts.GetValueOrDefault(account);
            if (admitted >= totalLimit || byIp >= ipLimit || (account != null && byAccount >= accountLimit))
            {
                retry = Math.Max(1, (int)Math.Ceiling((window - elapsed).TotalSeconds));
                return false;
            }
            sources[ip] = byIp + 1;
            if (account != null) accounts[account] = byAccount + 1;
            if (concurrencyLimit > 0) active++;
            admitted++;
            return true;
        }
    }

    internal void Exit()
    {
        lock (gate) active--;
    }
}
