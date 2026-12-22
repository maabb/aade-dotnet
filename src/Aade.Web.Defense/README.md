# AADE Web Defense

A local .NET 8 and .NET 10 preview for ASP.NET Core. The package adds application traffic limits, a Minimal API sign-in filter and a raw upload endpoint backed by a local ClamAV daemon. It has no third-party .NET dependencies. Only scanned uploads require ClamAV.

## Integration

This excerpt assumes the app has configured authentication and authorization. Use your own login DTO, credential verifier, and storage service. Review the defaults against measured traffic before rollout.

```csharp
using Aade.Web.Defense;

builder.Services.AddAadeDefense(new DefenseOptions
{
    RequestsPerIp = 60,
    RequestsPerWindow = 1200,
    MaxConcurrentRequests = 128,
    SignInsPerAccount = 5,
    SignInsPerIp = 20,
    MaxUploadBytes = 4 * 1024 * 1024
});
var app = builder.Build();

// Apply trusted forwarded headers first if a proxy terminates the connection.
app.UseAadeDefense();
app.UseAuthentication();
app.UseAuthorization();

app.MapPost("/session", VerifyCredentials)
    .AllowAnonymous()
    .LimitSignIns<LoginRequest>(input => input.Account);

app.MapScannedUpload("/documents", async (context, bytes) =>
{
    await SavePrivateDocumentAsync(context.User, bytes, context.RequestAborted);
    return Results.NoContent();
}).RequireAuthorization("documents.write");
```

Register the services and middleware once. For use with AADE Guard also declare the public sign-in method and the protected upload policy in the app's reviewed inventory. Never map a second unscanned path to the same storage operation.

Apply `LimitSignIns` once per endpoint. Duplicate filters fail when the endpoint is built. Supply one account selector and one clean upload callback. Both APIs reject multicast delegates. If a clean upload requires multiple operations, await them inside one handler and define how to recover from partial failures.

## Traffic and sign-in limits

| Budget | Defaults |
|---|---|
| All requests | 1,200 per process and 60 per peer IP in a 10-second window |
| In-flight requests | 128 across the middleware, no queue |
| Sign-in attempts | 300 per process, 20 per peer IP and 5 per account in a 1-minute window |
| In-flight uploads | 4 across reading, scanning and calling the handler |

The middleware limits requests that reach it. Put it early. It reads Connection.RemoteIpAddress and groups IPv4-mapped IPv6 with IPv4. Unknown peers share one bucket. Do not trust caller-supplied forwarding headers. Configure trusted proxy addresses explicitly. Clients behind NAT share a budget.

The sign-in filter runs after input binding and before the handler. Apply it to every relevant Minimal API route. Select a stable account identifier matching your identity store's normalization and alias rules. The filter trims and compares case-insensitively. Blank or over-256-character identifiers return 400. Never select a password. Every admitted login attempt counts, including successes. Combine this with MFA and the identity provider's own controls. Test shared-network and account lockout effects before enabling.

Exhausted limits return an empty 429, Cache-Control no-store and Retry-After in seconds. Fixed windows allow a burst at a boundary. Budgets reset on process restart and are independent on each replica. Use edge limits and shared identity controls for a fleet. Network saturation and distributed floods require upstream protection. The meter `Aade.Web.Defense` exposes `aade.defense.rejections` with a bounded reason tag. It omits user identifiers, addresses, upload data and scanner replies.

## Scanned files

Use a maintained local clamd with current signatures on 127.0.0.1 port 3310, or change ClamAvPort. Do not expose the unauthenticated ClamAV port publicly. Set StreamMaxLength, MaxFileSize and MaxScanSize appropriately, enable AlertExceedsMax, and monitor signature freshness. Keep supported file types and archive limits conservative.

POST one raw file with Content-Type application/octet-stream and no Content-Encoding. The default maximum is 4 MiB per file with a configurable ceiling of 64 MiB. Size the memory budget for concurrent uploads. Set body limits and timeouts at your proxy and host too. The read timeout is 30 seconds and the scanner timeout is 10 seconds. Use only the supplied bytes inside the clean handler. Authorize the operation, validate the file type and business rules, and store it under a generated name outside the web root.

| Result | Behavior |
|---|---|
| Exact clean verdict | Calls your handler once with the bytes that were scanned |
| 400, 413 or 415 | Empty or inconsistent body, excessive size or unsupported format |
| 408 or 429 | Body timeout or busy server |
| 422 | Scanner flagged the content |
| 503 | Scanner unavailable, timed out or returned an unrecognized verdict |

Only an explicit clean result reaches the handler. A clean result cannot rule out unknown malware, encrypted contents or skipped content inside archives. If using the optional real-scanner test, the bundled fixture uses one harmless signature. Never use that test database in production.

## References

[ASP.NET Core rate limiting](https://learn.microsoft.com/en-us/aspnet/core/performance/rate-limit?view=aspnetcore-10.0), [OWASP authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html), [OWASP file upload](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html), [ClamAV protocol](https://docs.clamav.net/manual/Usage/ClamdProtocol.html).
