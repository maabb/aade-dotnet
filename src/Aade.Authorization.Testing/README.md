# AADE for ASP.NET Core

Compare a permitted request with a refused request in TestServer. AADE checks the authorization middleware decision as well as the HTTP status. It can identify a handler when the application supplies a single explicit failure reason.

## Test host setup

Reference this package in a .NET 8 or .NET 10 integration test project. On .NET 8 also reference the matching Microsoft.AspNetCore.TestHost package. Use a fresh test host and register the recorder after authorization and any custom result handler.

```csharp
using Aade.Authorization.Testing;
using Microsoft.AspNetCore.TestHost;

builder.Services.AddAadeTesting();
```

## Compare two requests

In a started test application, supply the request path and method and arrange identities using your existing test authentication setup. The example assumes a fixture that recognizes an owner and a non-owner. Both actions configure the same invoice. The allowed request runs first.

```csharp
AuthorizationSender send = app.GetTestServer().SendAsync;
var edit = new AuthorizationPair("OnlyOwnerEdits", "PUT", "/invoices/{id}", 204)
    { RequireSamePath = true };
var suite = new AuthorizationSuite();
await suite.CheckAsync(send, edit, EditAs("Alice"), EditAs("Bob"));
var report = suite.Complete();
report.WriteTo();
report.EnsurePassed();
```

Replace `EditAs` with your own `Action<HttpContext>` factory. Finish asynchronous setup before calling AADE. Request actions and handler mapping callbacks must run synchronously. A custom sender must call the supplied action exactly once per request. For example, a fixture that accepts an actor in `HttpContext.Items` could use the following helper in the test.

```csharp
static Action<Microsoft.AspNetCore.Http.HttpContext> EditAs(string actor) => context =>
{
    context.Request.Method = "PUT";
    context.Request.Path = "/invoices/123";
    context.Items["actor"] = actor;
};
```

Use an isolated resource if a successful write changes the next request. Assert database effects separately. Use the exact route template from `RouteEndpoint.RoutePattern.RawText`. For a named denial, replace the registration with `builder.Services.AddAadeTesting(names => names.Map<OwnershipHandler>("invoice.owner"))` and set `DeniedBy = "invoice.owner"` on the pair. Only map an existing handler that supplies an explicit failure reason.

The default expects a 403 forbid. Set `DeniedStatus = 404` for a masked forbid, `401` for a challenge, or `302` with a root-relative `LoginPath` for a login redirect. Only forbids support named attribution.

## Verify persisted changes

For a write, replace the CheckAsync call above with this check. Supply your own reader returning a fresh immutable value, such as Task<int> for a revision.

```csharp
await suite.CheckWriteAsync(send, edit, EditAs("Alice"), EditAs("Bob"),
    token => ReadInvoiceRevisionAsync(123, token),
    (before, after) => after == before + 1);
```

AADE enforces the same arranged path and reads before either request, after the allowed response and after denial. The first two values must differ and satisfy the predicate. The last two must compare equal using EqualityComparer<T>.Default. Use independent reads of isolated committed state. Mutable objects, cached reads and competing writers can mislead the test. The check covers only what the snapshots capture. Verify asynchronous jobs and other effects separately.

WriteMismatch fails the suite. Interrupted reads leave it incomplete. Start a fresh suite and reset data before retrying. Reports omit snapshot values. Approved baselines keep the write requirement so downgrading to a plain pair fails comparison.

Open `TestResults/aade/index.html` under the test output directory. The report also includes JSON and plain text. Keep identifiers and templates public. To compare against reviewed expectations, pass `AuthorizationBaseline.Load(path)` to `Complete`. Generate a candidate with `report.CreateBaseline().ToJson()` only after a passing run and review it before approval.
