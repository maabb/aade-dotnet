using System.Net;
using System.Security.Claims;
using Aade.Authorization.Guard;
using Invoices;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;

// Local smoke test only. No sign-in endpoint or long-lived keys.
const string scheme = CookieAuthenticationDefaults.AuthenticationScheme;
const string template = "/invoices/{id}";
var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = Environments.Production });
builder.Configuration.Sources.Clear();
builder.Logging.ClearProviders();
builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0));
builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
builder.Services.AddAuthentication(scheme).AddCookie(options =>
{
    options.Events.OnRedirectToLogin = context =>
    {
        context.Response.StatusCode = 401;
        return Task.CompletedTask;
    };
    options.Events.OnRedirectToAccessDenied = context =>
    {
        context.Response.StatusCode = 403;
        return Task.CompletedTask;
    };
});
builder.Services.AddInvoicePolicy();

var file = Path.GetTempFileName();
try
{
    await using var app = builder.Build();
    app.UseRouting();
    app.UseAuthentication();
    app.UseAuthorization();
    app.UseAadePolicyGuard([new("PUT", template, "edit")], new PublicRoute("GET", "/health"));
    app.MapGet("/health", () => "healthy").AllowAnonymous();
    app.MapPut(template, async (string id) =>
    {
        await File.AppendAllTextAsync(file, id + "\n");
        return Results.NoContent();
    }).RequireAuthorization("edit");

    await app.StartAsync();
    var origin = new Uri(app.Urls.Single());
    if (!origin.IsLoopback || !app.Environment.IsProduction())
        throw new InvalidOperationException("Expected a loopback Production host.");

    using var client = new HttpClient(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseProxy = false
    }) { BaseAddress = origin, Timeout = TimeSpan.FromSeconds(10) };
    if (await client.GetStringAsync("/health") != "healthy")
        throw new InvalidOperationException("Public health check failed.");

    var options = app.Services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get(scheme);
    string Cookie(string name, bool active, bool expired = false)
    {
        var identity = new ClaimsIdentity([
            new Claim(ClaimTypes.Name, name),
            new Claim("active", active ? "yes" : "no")], scheme);
        var ticket = new AuthenticationTicket(new ClaimsPrincipal(identity), scheme);
        if (expired) ticket.Properties.ExpiresUtc = DateTimeOffset.UtcNow.AddMinutes(-1);
        return $"{options.Cookie.Name}={options.TicketDataFormat.Protect(ticket)}";
    }

    async Task Verify(string actor, string? cookie, int expectedStatus, string expectedFile, int id = 123)
    {
        using var request = new HttpRequestMessage(HttpMethod.Put, $"/invoices/{id}");
        if (cookie != null) request.Headers.Add("Cookie", cookie);
        using var response = await client.SendAsync(request);
        var status = (int)response.StatusCode;
        if (status != expectedStatus || await File.ReadAllTextAsync(file) != expectedFile)
            throw new InvalidOperationException($"{actor} returned {status}, expected {expectedStatus}, or persisted data differed.");
        Console.WriteLine($"PASS {actor} HTTP {status} and persisted state");
    }

    var owner = Cookie("Alice", true);
    await Verify("Anonymous", null, 401, "");
    await Verify("Owner", owner, 204, "123\n");
    await Verify("Expired owner", Cookie("Alice", true, expired: true), 401, "123\n");
    await Verify("Non-owner", Cookie("Bob", true), 403, "123\n");
    await Verify("Disabled owner", Cookie("Alice", false), 403, "123\n");
    await Verify("Different invoice", owner, 403, "123\n", 456);
    await Verify("Owner after denials", owner, 204, "123\n123\n");
    await app.StopAsync();
    Console.WriteLine($"PASS .NET {Environment.Version} published Production Kestrel smoke test");
}
finally
{
    File.Delete(file);
}
