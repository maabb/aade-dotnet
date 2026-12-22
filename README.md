# AADE for ASP.NET Core

AADE helps ASP.NET Core teams review public routes, verify the reason for denied requests and limit traffic. Start with the [403 example](#see-the-same-403-come-from-two-different-rules). This MIT preview builds from source.

For deployment, use a supported, patched .NET 10 runtime. The .NET 8 target is for legacy compatibility tests. Read the [release and rollback guide](docs/release.md) and [security policy](SECURITY.md).

## Limit traffic, slow repeated sign-ins and scan uploads

[Aade.Web.Defense](src/Aade.Web.Defense/README.md) is an optional ASP.NET Core runtime package. Use `builder.Services.AddAadeDefense()` and `app.UseAadeDefense()` for per-process request budgets. Add `.LimitSignIns<LoginRequest>(x => x.Account)` to sign-in handlers. Use `app.MapScannedUpload` for bounded raw-file POSTs checked by a local ClamAV daemon. See the [integration guide](src/Aade.Web.Defense/README.md) for requirements, settings and response codes.

```powershell
dotnet pack src/Aade.Web.Defense -c Release -o artifacts
dotnet add path/to/Web.csproj package Aade.Web.Defense --version 0.1.0-preview.1 --source "$PWD/artifacts"
```

Run `./tools/VerifyPackage.ps1` to verify the three local archives. On a Linux test host with ClamAV 1.5 and PowerShell installed, run `python3 tools/WithTestClam.py pwsh -File tools/VerifyPackage.ps1` to include a private scanner with a harmless test-only signature. This fixture performs no malware download. Keep it separate from production scanners.

## Protect new endpoints at startup

[Aade.Authorization.Guard](src/Aade.Authorization.Guard/README.md) checks public exceptions and explicit authorization when an ASP.NET Core app starts. Install the guard in your web app and keep the testing package below in the test project.

From the repository root, pack the guard. Replace the project path with your web project.

```powershell
dotnet pack src/Aade.Authorization.Guard -c Release -o artifacts
dotnet add path/to/Web.csproj package Aade.Authorization.Guard --version 0.1.0-preview.2 --source "$PWD/artifacts"
```

```csharp
using Aade.Authorization.Guard;

// In Program.cs with authentication and authorization already configured
app.UseAadeGuard(new PublicRoute("GET", "/health"));
app.MapGet("/health", () => "healthy").AllowAnonymous();
app.MapGet("/orders", () => "orders").RequireAuthorization();
```

Try adding a public POST on the same path. Startup will fail until you protect, remove or explicitly review that method. First run `app.ReviewAadeRoutes(...).EnsurePassed()` after mapping endpoints in a test. Read the [limitations](src/Aade.Authorization.Guard/README.md#scope) before adoption.

### Require a specific policy on every protected method

Use the strict guard in place of the basic registration when a sign-in requirement alone is insufficient. This example uses the [invoice policy](samples/Invoices/InvoicePolicy.cs), registered with `builder.Services.AddInvoicePolicy()`, and an existing `EditInvoice` handler.

```csharp
RequiredPolicy[] rules = [new("PUT", "/invoices/{id}", "edit")];
var health = new PublicRoute("GET", "/health");
app.UseAadePolicyGuard(rules, health);
app.MapGet("/health", () => "healthy").AllowAnonymous();
app.MapPut("/invoices/{id}", EditInvoice).RequireAuthorization("edit");
```

In a test, call `app.ReviewAadePolicies(rules, health).EnsurePassed();` after mapping. Removing the policy name or adding a new unreviewed protected method fails the review. The named policy must include `RequireAuthenticatedUser()` and use the default ASP.NET Core policy provider. [See the complete published smoke test](tests/Guard.Smoke/Program.cs).

## Verify authorization behavior in tests

**Would your authorization test still pass if the wrong rule denied access?** AADE compares an allowed request with a denied request in ASP.NET Core TestServer. It checks the middleware decision behind the HTTP response and can identify the handler that supplied a single explicit failure reason.

Suppose an invoice owner gets 204 and another user gets 403. Now disable the other user's account. Both status assertions can stay green even when the account rule prevents the ownership check from running.

| What the test observes | HTTP statuses | AADE result |
|---|---|---|
| Ownership handler denies the edit | 204 / 403 | `Verified` |
| Account handler denies the edit first | 204 / 403 | `CoverageLost` |
| Authorization succeeds and the endpoint returns 403 | 204 / 403 | `Inconclusive` |
| Both accounts are disabled | 403 / 403 | `AllowedCaseFailed` |

The first two rows assume a named ownership expectation and one explicit reason. With no handler label AADE checks the policy outcome and returns `BehaviorMatched` on success. [See the evidence checks](docs/evidence.md).

Local preview · .NET 8 and .NET 10 · MIT · No production package required

## See the same 403 come from two different rules

Run this [single test](tests/Invoice.Tests/PairTests.cs) from the repository root with the .NET 10 SDK.

```sh
dotnet test tests/Invoice.Tests -f net10.0 -c Release --filter FullyQualifiedName~Same_status_different_denial --logger "console;verbosity=detailed"
```

```text
204 / 403 | Verified | invoice.owner
204 / 403 | CoverageLost | account.active
```

The test passes when AADE catches the change. Only the non-owner's account state changes. The test host stops on the first explicit failure, so the disabled account never reaches the ownership rule.

## Run the example

Install the .NET 10 SDK and both .NET 8 and .NET 10 ASP.NET Core runtimes. From the repository root run the full suite or use the second command for a .NET 10 demonstration.

```sh
dotnet test Aade.Authorization.slnx -c Release --tl:off -v:minimal
dotnet test tests/Invoice.Tests -f net10.0 -c Release --filter FullyQualifiedName~Approved_invoice_suite --tl:off -v:minimal
dotnet test tests/Invoice.Tests -c Release --filter Category=Unit
```

Open `tests/Invoice.Tests/bin/Release/net10.0/TestResults/aade/index.html` after either of the first two commands. The unit-only run leaves the previous files in place and skips the AADE summary.

The [sample policy](samples/Invoices/InvoicePolicy.cs) has no AADE dependency. The [xUnit tests](tests/Invoice.Tests/PairTests.cs) supply identities in the test host. The example endpoint does not persist writes. The regression tests assert that AADE detects a bad fixture, so a passing test suite is expected. Add `--logger "console;verbosity=detailed"` to see their diagnostics.

## Add a pair to your test

Build the local preview with `dotnet pack src/Aade.Authorization.Testing -c Release -o artifacts`. Add the absolute path to `artifacts` as a NuGet source alongside your normal sources. Put this reference in an `ItemGroup` in your .NET 8 or .NET 10 test project and keep the recorder out of production.

```xml
<PackageReference Include="Aade.Authorization.Testing" Version="0.1.0-preview.12" />
```

After registering authorization and any custom result handler in your test host, label the handlers that already supply an explicit `AuthorizationFailureReason`. The type mapping belongs in test setup.

```csharp
using Aade.Authorization.Testing;
using Microsoft.AspNetCore.TestHost;

builder.Services.AddAadeTesting(names => names
    .Map<OwnershipHandler>("invoice.owner")
    .Map<AccountHandler>("account.active"));
```

Provide two request configurations to the application's TestServer. In this example `EditAs` configures the request method, actual path and a synthetic authenticated identity. See `PairTests.cs` for the complete implementation. Replace the fixture setup with your own.

```csharp
var expected = new AuthorizationPair(
    "OnlyOwnerEdits", "PUT", "/invoices/{id}", 204, DeniedBy: "invoice.owner")
    { RequireSamePath = true };

AuthorizationSender send = app.GetTestServer().SendAsync;
var result = await send.CheckAuthorizationAsync(
    expected, allowed: EditAs("Alice"), denied: EditAs("Bob"));

result.EnsurePassed();
```

Use `EnsurePassed()` or assert `result.Passed` with `result.Message`. Simply receiving a result does not fail a test.

Await asynchronous setup before calling AADE. Both request actions and the handler mapping callback passed to `AddAadeTesting` must finish synchronously. An `async` lambda passed as an `Action<T>` becomes `async void` and can leave setup incomplete. AADE rejects these callbacks before registration or request execution. Supply a single sender delegate.

For two actors accessing the same resource, `RequireSamePath` compares the arranged `PathBase` and `Path` case-sensitively, without saving their values. It ignores the host, query, headers, body and any later path rewrites. Leave it off when comparing different resources. Both cases must resolve to the same route endpoint instance even when this option is off.

On .NET 8, reference the matching Microsoft.AspNetCore.TestHost package in the test project if you use TestServer. Pass its `SendAsync` method as shown above. The .NET 8 library depends only on the ASP.NET Core shared framework. On .NET 10 you can also pass the TestServer directly. A custom sender must call the supplied arrangement action exactly once on a fresh context, execute middleware including response-starting callbacks, and return a finite, readable response body. A second arrangement attempt throws before running the fixture again and invalidates that request's evidence.

### Check the write as well as the response

Call `CheckWriteAsync` on an isolated resource. Supply a fresh immutable snapshot, such as a revision number read from storage. Here `ReadInvoiceRevisionAsync` reads invoice 123 and both actors target that invoice.

```csharp
var suite = new AuthorizationSuite();
await suite.CheckWriteAsync(send, expected, EditAs("Alice"), EditAs("Bob"),
    token => ReadInvoiceRevisionAsync(123, token),
    (before, after) => after == before + 1);
var report = suite.Complete();
report.WriteTo();
report.EnsurePassed();
```

AADE reads before the allowed request, after its response drains and after the denied response drains. The first change must meet the predicate. The final snapshot must equal the second. Use value equality and committed state with no competing writers. The baseline records `verifyWrite` and `requireSamePath`. Removing this check fails comparison. Snapshots and predicate code are excluded from reports and baselines. Review fixture changes in source control. [See a working consumer](tests/Package.E2E/Program.cs).

## Check sign-in and permission rules separately

| Expected negative response | Required middleware decision | Pair options |
|---|---|---|
| 403 | Forbid | Default. Set `DeniedBy` to verify one named failure. |
| 404 | Forbid | Set `DeniedStatus = 404` for a result handler that hides forbidden resources. Supports `DeniedBy`. |
| 401 | Challenge | Set `DeniedStatus = 401`. |
| 302 | Challenge | Set `DeniedStatus = 302` and a public `LoginPath`. |

Choose the expected response from the application's contract before running the test. A missing route cannot satisfy a masked forbid. An endpoint returning 401 after authorization succeeded cannot satisfy a challenge check. Existing schema v1 baselines that omit `deniedStatus` still expect 403. Changing the expected status, login path or same-path requirement fails comparison and requires review.

```csharp
// Example MVC action. Configure SignedIn and Anonymous with your test identities.
var api = new AuthorizationPair("AccountApi", "GET", "api/auth/isAuthorized", 200)
    { DeniedStatus = 401 };
var browser = api with
    { TestId = "AccountBrowser", DeniedStatus = 302, LoginPath = "/Account/Login" };
var result = await send.CheckAuthorizationAsync(api, SignedIn, Anonymous);
result.EnsurePassed();
```

Use the browser definition for a host configured to redirect anonymous users. AADE checks the exact login path at handler return, after response-start callbacks and in the response returned by the sender. It accepts a root-relative target or an absolute URL with the request scheme, host and effective port. The default port (443 for HTTPS or 80 for HTTP) may be explicit or omitted. Ports compare numerically. The declared path uses letters, digits, slashes and `-._~` with no dot segments. Redirect queries are ignored. AADE never follows the redirect or includes the observed Location header in reports.

The request path starts with `/`. Copy the expected template from `RouteEndpoint.RoutePattern.RawText`, which can omit that slash for MVC. AADE gives a leading-slash hint on mismatches and keeps comparison exact.

## Run a suite against reviewed expectations

Use one `AuthorizationSuite` per run. Give each scenario a unique, case-sensitive ID and await every check before calling `Complete` once. Start a new suite after a rejected definition, duplicate ID or interrupted check. In the [invoice example](tests/Invoice.Tests/PairTests.cs), `EditAs` grants Alice the admin role only on the admin route.

```csharp
AuthorizationSender server = app.GetTestServer().SendAsync;
var suite = new AuthorizationSuite();
await suite.CheckAsync(server,
    new("OnlyOwnerEdits", "PUT", "/invoices/{id}", 204, "invoice.owner") { RequireSamePath = true },
    EditAs("Alice"), EditAs("Bob"));
await suite.CheckAsync(server,
    new("AdminOnly", "PUT", "/admin/{id}", 204),
    EditAs("Alice", path: "/admin/123"), EditAs("Bob", path: "/admin/123"));

var baseline = AuthorizationBaseline.Load(
    Path.Combine(AppContext.BaseDirectory, "authorization-baseline.json"));
var report = suite.Complete(baseline);
report.WriteTo();
report.EnsurePassed();
```

Write the report before asserting so that a failed comparison still leaves evidence. A missing scenario or any change to its declared method, route template, allowed status or denial label fails the comparison. Removing a denial label also fails. An added scenario is informational and must still pass its own checks. The baseline cannot detect changes to how you arrange identities or resources.

### Approve a baseline

1. For the first review, replace the load and completion lines above with the following code. Run the **entire** suite. A candidate can only be created from a passing report. An empty, interrupted or failing run cannot produce one.

   ```csharp
   var report = suite.Complete();
   File.WriteAllText(Path.Combine(AppContext.BaseDirectory, "candidate.json"),
       report.CreateBaseline().ToJson());
   ```

2. Check each scenario against the intended access rules. Review the fixture, expected status and whether the scenario requires a named denial. Copy the approved candidate into the test project as [authorization-baseline.json](tests/Invoice.Tests/authorization-baseline.json). Keep it under version control and copy it to the test output with this project item.

   ```xml
   <None Remove="authorization-baseline.json" />
   <None Include="authorization-baseline.json" CopyToOutputDirectory="Always" />
   ```

3. Restore the normal comparison code and rebuild before rerunning. The explicit include requires the reviewed file and refreshes stale output copies. A `--no-build` run uses the previous build's copy. For intentional changes, review the diff against the approved file before replacing it. Keep approval manual. CI should always load the checked-in schema v1 baseline.

### Reports and terminal output

`report.WriteTo()` writes under `AppContext.BaseDirectory/TestResults/aade/`. Open `index.html` offline for expandable scenario details, use `report.json` for machine-readable results and read `summary.txt` for counts, changes and failures.

Treat a missing summary or a write exception as an incomplete refresh. If removing the previous summary or replacing JSON or HTML fails, AADE attempts to move the old HTML to `previous-<id>.html` to prevent an old pass from appearing current. A locked file can prevent that move. Resolve the file error and rerun the suite before relying on any files in the directory.

The package imports an MSBuild target that prints a fresh default summary and HTML path after a successful VSTest run. Use `--tl:off -v:minimal` for plain console output or `-p:AadeShowSummary=false` to disable the target. A failed test can stop MSBuild before the target runs. `EnsurePassed()` includes the summary in the exception.

Use `report.WriteTo(directory)` with distinct directories for concurrent suites. Only the default directory is checked by MSBuild. To send the summary directly to xUnit output, use `output.WriteLine(report.Summary())` with `ITestOutputHelper`.

## What a result means

| Pair verdict | Meaning |
|---|---|
| Verified | Both statuses, method and matched route agree. Exactly one explicit failure reason identified the expected handler. |
| BehaviorMatched | The policy succeeded for the allowed case and produced the expected forbid or challenge for the other case. No handler was attributed. |
| DeniedCaseFailed | The negative response had an unexpected status or login destination. An unexpected negative status takes precedence if both statuses are wrong. |
| AllowedCaseFailed | The comparison request did not return its expected 2xx status. Check the fixture first. |
| CoverageLost | Another named reason was observed for the denied request. This alone cannot prove that a specific handler was skipped. |
| WriteMismatch | The permitted change was missing or unexpected, or the observed state changed during denial. |
| Inconclusive | Evidence is incomplete, ambiguous or inconsistent. A strict assertion fails. |

The optional `result.Denial` describes the negative request independently. A verified denial cannot compensate for a failed positive case. The original `INamedAuthorizationControl` interface is still supported. Exact type mappings take priority.

For lower-level single-request tests, use `ExpectedDenial.Load(path)` with the [PascalCase expectation](tests/Invoice.Tests/invoice-baseline.json) shown in [InvoiceTests](tests/Invoice.Tests/InvoiceTests.cs). Attach a fresh `DecisionProbe` to each request. Reattaching a probe invalidates its evidence. Both baseline loaders reject duplicate or unknown fields and malformed text. They accept UTF-8 or byte-order-marked UTF-16 and UTF-32.

## Scope and safety

- Both requests run sequentially, allowed first. Arrange isolated resources or reset data when a write can affect the second request. The developer controls all conditions except the one being compared.
- The pair expects finite responses, an exact route template and method, one 2xx success and one configured negative response. Dynamic routing that constructs a fresh endpoint for each request gives an inconclusive result. The allowed policy must succeed and its result handler must forward once to completion. AADE compares the downstream status with the status at handler return and response start.
- A verified denial identifies the handler attached to the single reported failure reason. Other requirements may still be unmet. The recorder cannot show that every other handler ran or that the endpoint persisted the intended write. Verify side effects separately.
- One handler type must represent one stable control for type mapping. Do not map multipurpose handlers to a single label. Mapped labels are reserved for their registered handler type. Never change authorization behavior to generate a reason. Ordinary unmet role requirements can support behavior checks without identifying a handler.
- Multiple explicit failures, unobserved decisions and missing names cannot yield verified attribution. Imperative authorization calls inside an endpoint are outside this recorder.
- Keep test and control identifiers public and stable. Messages use these labels and statuses. The application and runner may have their own logs.
- The examples use xUnit 2. Only the scenarios you run are evaluated. Write checks cover the supplied snapshots. They cannot detect transient changes reverted between reads, delayed jobs, other records or effects outside the snapshot.

## Verify the package from source

From the repository root, run the same [PowerShell script](tools/VerifyPackage.ps1) used in CI. Install both .NET 8 and .NET 10 ASP.NET Core runtimes first. The [package consumer](tests/Package.E2E/Program.cs) stays outside the solution so it can test a packed preview in a fresh cache. Its [NuGet configuration](tests/Package.E2E/NuGet.Config) selects the local archive for AADE and NuGet.org for dependencies. The script compares the packed and restored file hashes before running the consumer.

```powershell
./tools/VerifyPackage.ps1
```

The script removes its temporary cache and restore metadata when it exits. To run the consumer independently after packing, use `dotnet msbuild tests/Package.E2E -restore -t:VerifyPackage -p:Configuration=Release`. That command uses your usual package cache. Use the script to verify rebuilt packages with the same version.

The consumer checks actual writes, denial attribution, challenges, baseline replay, privacy and assertion failures. The MSBuild check fails on a missing package import, a missing fresh summary or a stale summary on a second invocation with no new report. Open `passing/index.html`, `challenges/index.html` and `regression/index.html` under `artifacts/e2e/` for .NET 10 or `artifacts/e2e/net8.0/` for .NET 8. The regression report deliberately shows three failures and a missing scenario.

The verifier also publishes a guard-only app on each runtime, starts Kestrel on an ephemeral loopback port in Production mode and sends HTTP requests with temporary cookie identities. It checks the on-disk invoice log after every request and removes the temporary data. The write report is under `writes/index.html` in each runtime's package results.

### Local fallback for restricted environments

If a sandbox blocks the VSTest loopback socket, run `dotnet run --project tools/LocalTests -c Release`. This uses xUnit discovery and execution in process and returns a nonzero exit code for failures, skips or an empty run. Its report is at `tools/LocalTests/bin/Release/net10.0/TestResults/aade/index.html`. It does not exercise VSTest or its MSBuild hooks.

## Design and license

Read the [evidence model and regression cases](docs/evidence.md) and the [performance methodology](tools/Performance/README.md). Distributed under the [MIT license](LICENSE).

