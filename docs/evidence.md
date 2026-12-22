# What a passing authorization pair establishes

AADE answers a narrow question. When a request is refused, did the authorization middleware report the expected outcome for the same endpoint that accepted the control request?

## Reproduce a misleading 403

Run this from the repository root with the .NET 10 SDK.

```sh
dotnet test tests/Invoice.Tests -c Release -f net10.0 --filter FullyQualifiedName~Same_status_different_denial --logger "console;verbosity=detailed"
```

The [test](../tests/Invoice.Tests/PairTests.cs) holds the invoice, owner, non-owner, route and expected policy constant. When Bob is active, the ownership handler rejects him. When Bob is disabled, the account handler rejects him first. Both pairs return 204 and 403. The test requires `Verified` for the first pair and `CoverageLost` with `account.active` for the second. A separate concurrency test checks that 24 simultaneous pairs retain independent evidence.

The [package consumer](../tests/Package.E2E/Program.cs) adds a stateful example. It counts writes separately from permission outcomes. Its intentionally failing report also shows what happens when the denied actor unexpectedly performs a write.

## How the recorder decides

1. [CheckAuthorizationAsync](../src/Aade.Authorization.Testing/AuthorizationPair.cs) validates expectations, arranges each request and attaches an independent probe. It drains each finite response before evaluating the pair.
2. [AddAadeTesting](../src/Aade.Authorization.Testing/TestHostRegistration.cs) decorates the application's result handler through dependency injection. The application keeps its normal policies and handler lifetimes.
3. [RecordingResultHandler](../src/Aade.Authorization.Testing/RecordingResultHandler.cs) observes the policy outcome before calling the original handler. An allowed request needs one successful forward on the original context. A forbid or challenge must not forward.
4. [DecisionProbe](../src/Aade.Authorization.Testing/DecisionProbe.cs) checks the decision, endpoint, method and statuses. A named verdict requires one explicit failure reason with an exact type mapping or a valid fallback label.
5. [AuthorizationReport](../src/Aade.Authorization.Testing/AuthorizationReport.cs) compares the declared scenarios with the reviewed baseline. A suite can fail even with zero failed pairs when an approved check disappears or its contract changes.

## Regression cases

| Situation | Expected observation |
|---|---|
| A result handler swallows an exception, returns before the forwarded task completes, or turns 409 into 204 | Inconclusive |
| The allowed handler swaps the endpoint, or both requests select different endpoints sharing a route template | Inconclusive |
| Downstream code uses a different method or endpoint at response start or when returning to the result handler | Inconclusive even if the original value is restored later |
| A fallback handler label throws when read | Behavior-only checks skip the label. Named checks remain inconclusive |
| Application middleware clears request items between two authorization passes | Inconclusive because the recorder observes both decisions |
| A response-start callback changes a 403 to 200 after the probe callback | Single-request evidence is inconclusive and the pair fails its denied case |
| A forbid or challenge replaces a different provisional status | Can pass when the handler supplies the expected outcome and status. An unchanged preexisting denial remains inconclusive |
| A redirect omits or explicitly names the default HTTP or HTTPS port | Same origin if scheme and host match. A changed port or a duplicate port fails |
| A login redirect uses an expanded IPv6 address and the request uses its compressed spelling | The same address and effective port pass. A different address or port fails |
| Response reading or disposal fails during either request | The exception reaches the test and the interrupted suite cannot be approved |
| Two checks reserve the same ID while the first is running | Only the first sends requests. The duplicate prevents approval |
| A reviewed file contains an invalid method, a control character in its route or malformed Unicode in a property name | Both suite and single-request loaders reject the file |
| A custom result handler returns 404 for a policy forbid | Can pass only when 404 is explicitly expected |
| No matching route, or an endpoint returns 404 after a successful policy decision | Cannot satisfy a masked forbid |
| A challenge changes the request host to match a foreign login URL | Denied case fails against the original request origin |
| The actor test accidentally targets a different invoice with `RequireSamePath` enabled | Inconclusive even if the named denial was verified |
| A new scenario passes while an approved scenario has been removed | Suite fails |

See the [pair tests](../tests/Invoice.Tests/PairTests.cs), [challenge tests](../tests/Invoice.Tests/ChallengeTests.cs), [single-request tests](../tests/Invoice.Tests/InvoiceTests.cs) and [baseline tests](../tests/Invoice.Tests/ReportUnitTests.cs).

## Where other checks help

- Use endpoint metadata checks to inventory routes and identify missing policies. AADE evaluates only the scenarios supplied by the suite. A newly added endpoint can be absent from all passing tests.
- Use handler unit tests to exercise individual branches. A reported failure reason identifies its supplied handler. It cannot establish that every handler ran or that the named rule was the sole cause.
- Assert persistence, side effects and response content in application tests. Even after successful authorization, other middleware can end a request early. An identical path can also select different data through a query or tenant header.
- Test imperative authorization calls, hosted authentication configuration and infrastructure separately. A synthetic TestServer identity does not exercise a real login provider.

Microsoft documents [integration tests and test authentication](https://learn.microsoft.com/en-us/aspnet/core/test/integration-tests?view=aspnetcore-10.0) and [custom forbidden responses](https://learn.microsoft.com/en-us/aspnet/core/security/authorization/customizingauthorizationmiddlewareresponse?view=aspnetcore-10.0). Use [OWASP's authorization regression testing guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Regression_Testing_Cheat_Sheet.html) to select actor, resource and action combinations.
