# AADE Authorization Guard

Stop an ASP.NET Core WebApplication from starting with undeclared endpoints or unreviewed public methods. Targets .NET 8 and 10 and requires only the shared ASP.NET Core framework.

## Try it

Reference Aade.Authorization.Guard 0.1.0-preview.3 from your local feed. Keep your existing sign-in and policies. This minimal example uses cookies to demonstrate a challenge.

```csharp
using Aade.Authorization.Guard;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthentication("Cookies").AddCookie();
builder.Services.AddAuthorization();
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.UseAadeGuard(new PublicRoute("GET", "/health"));

app.MapGet("/health", () => "healthy").AllowAnonymous();
app.MapGet("/orders", () => "orders").RequireAuthorization();
app.Run();
```

Add `app.MapPost("/health", () => "unexpected").AllowAnonymous();` before Run. Startup should fail with `UnapprovedPublicRoute | POST /health`. Remove the mapping or require authorization. Only approve another method after review. Start a fresh host after fixing any errors.

## Adopt safely

After all mappings in a test, before StartAsync, call `var review = app.ReviewAadeRoutes(new PublicRoute("GET", "/health"));`. Read `review.Findings` or call `review.EnsurePassed();`. Routing conventions can run during inspection. No handler is invoked. Run the startup check in CI before enabling it in production. A failing review prevents the application pipeline from starting normally.

Call `app.UseAadeGuard()` once if everything is protected. It snapshots approvals at registration, checks the host's route table during pipeline construction and leaves the request delegate unchanged.

- Private endpoints need IAuthorizeData, for example [Authorize] or RequireAuthorization("policy"). A fallback policy, imperative check, bare policy object or custom requirement alone does not meet this explicit convention.
- Public endpoints need AllowAnonymous and one PublicRoute per explicit HTTP method. Use uppercase A-Z verbs. Copy the exact RoutePattern.RawText, including prefixes and constraints. MVC can omit the leading slash. Parameterized approvals cover every matching value.
- The guard rejects mixed anonymous and authorization metadata even for deliberate exceptions. Map public endpoints outside protected groups. It also rejects empty or unsupported tables, unbounded public methods, ambiguous public matches and unused approvals. Public endpoints on different hosts cannot share one method/template approval.
- Failure messages include methods and route templates. Keep these public. An approval never grants access.

## Require a named policy

For a complete list of private routes, replace the basic guard with the strict guard. For the example above, register the policy before Build and update the orders route.

```csharp
// Before Build, in place of AddAuthorization()
builder.Services.AddAuthorization(o => o.AddPolicy("orders.read",
    p => p.RequireAuthenticatedUser().RequireRole("reader")));

// After Build and middleware setup, in place of the guard and route mappings above
RequiredPolicy[] rules = [new("GET", "/orders", "orders.read")];
var health = new PublicRoute("GET", "/health");
app.UseAadePolicyGuard(rules, health);
app.MapGet("/health", () => "healthy").AllowAnonymous();
app.MapGet("/orders", () => "orders").RequireAuthorization("orders.read");
```

Run `app.ReviewAadePolicies(rules, health).EnsurePassed();` after all mappings in a test. Both strict checks require the default policy provider and a registered policy containing the authenticated-user requirement. Use one exact policy name per private method and template. Additional requirements are allowed. Missing, ambiguous, unbounded or unreviewed private routes fail. The guard checks the policy name and authentication requirement only. Test role, account and ownership behavior separately. Apps using custom policy providers can use the basic declaration check.

## Scope

Only use with a static route table. Later changes, file-serving middleware before routing and independent pipelines are outside scope. The guard checks declarations once. Keep ASP.NET Core authorization and test actual identities, policies, ownership and side effects separately. Aade.Authorization.Testing can verify allowed and denied requests in a test project. The guard makes no external calls and stores no request data.
