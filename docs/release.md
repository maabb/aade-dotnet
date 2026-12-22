# Prepare and roll back a preview

AADE ships as three NuGet libraries. The sample and smoke tests use synthetic identities and run on loopback. Keep them off the public internet.

## P0 · Review the source

Inspect the staged diff, Git author and committer, MIT license, generated metadata and workflow permissions. Scan for secrets and review the history, logs and reports before changing visibility. Enable private vulnerability reporting and push protection where available. Read [SECURITY.md](../SECURITY.md).

Target a patched .NET 10 runtime for new deployments. .NET 8 reached end of support on 10 November 2026. See [Microsoft support dates](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core).

## P1 · Verify a clean checkout

Use the latest .NET 10 SDK, the ASP.NET Core 10 runtime and the final ASP.NET Core 8 runtime for compatibility checks. Run in PowerShell with Python 3.10+ and NuGet.org access. Stop on any failure, skipped suite or unavailable advisory feed.

```powershell
dotnet build Aade.Authorization.slnx -c Release -warnaserror -p:NuGetAudit=true -p:NuGetAuditMode=all
dotnet format Aade.Authorization.slnx --no-restore --verify-no-changes
dotnet test Aade.Authorization.slnx -c Release --no-build --tl:off
./tools/VerifyPackage.ps1
python tools/test_release.py
python tools/release.py
```

The consumer verifies archive hashes in a fresh cache, runs the package tests and publishes a local Kestrel smoke app. Keep each project's `bin/Release` outputs in place. The final command compares all six packaged DLLs with their corresponding local builds, checks package contents and writes three packages plus SHA256SUMS to artifacts/release. Use a fresh checkout for another build. A stale release folder causes a failure. Discard the entire candidate if any check fails.

## P2 · Review before sharing

Run the **NuGet preview** workflow on main with publication unchecked to rehearse. It calls the read-only test workflow on Windows and Ubuntu, then verifies the three Linux package checksums. The run uses no publishing key in rehearsal mode. Review the commit, package IDs, metadata and version numbers. Keep the release file list in sync with version changes.

Maintainers can configure [NuGet trusted publishing](https://learn.microsoft.com/en-us/nuget/nuget-org/trusted-publishing) for the release repository, workflow file `publish.yml` and environment `nuget`. Limit that environment to main. To publish, run **NuGet preview** on the reviewed main revision with publication checked and enter only the NuGet profile name. The workflow exchanges its GitHub identity for a short-lived key. Never enter a password or API key in workflow inputs.

Package pushes are sequential. On a partial failure, inspect the NuGet gallery and verify ownership and versions before continuing with the remaining files. Avoid blindly repeating a push. Confirm all three versions are indexed and install from NuGet.org in a fresh consumer.

## P3 · Roll out to a consuming app

Record the previous application image, exact package versions, route approvals and settings. In staging, run the route review before enabling startup enforcement. Test health, unauthenticated 401, allowed 204, forbidden 403 and unchanged state after a denial. Verify proxy addresses and 429 recovery with representative budgets. For uploads, confirm scanner readiness and failure handling. Retain upstream traffic controls.

Deploy one instance first and compare health, login failures, 429s and latency against the previous version. Stop on an unexpected authorization result, a denied write, failed health checks or widespread throttling. Route back to the previous healthy instance, restore the previous image and configuration together and repeat the same checks. Keep authorization enforced. Correct the defect in a new package version and repeat validation before continuing.
