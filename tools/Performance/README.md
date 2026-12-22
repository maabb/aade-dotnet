# AADE performance measurements

On Windows with .NET 10.0.11, preview.7 allocated 152,000 fewer bytes per 1,000 synthetic authorization pairs (3.2%). The stricter checks took about 0.067 ms more per suite in this run (2.3%). The timing ranges overlap. The JSON, HTML and summary files had identical hashes for the benchmark fixture.

| Operation | Preview.6 ms | Preview.7 ms | Preview.6 bytes | Preview.7 bytes |
| --- | ---: | ---: | ---: | ---: |
| Check 1,000 pairs and complete the suite | 2.9202 | 2.9873 | 4,798,770 | 4,646,770 |
| Parse the corresponding baseline | 1.2270 | 1.2418 | 439,560 | 447,560 |
| Summarize the passing report | 0.0002 | 0.0002 | 888 | 888 |
| Render HTML as a string | 0.6076 | 0.6113 | 1,658,550 | 1,658,550 |
| Write all three report files | 4.2472 | 4.1926 | 73,168 | 73,168 |

These are separate operations. The file measurement includes serialization and replacement on local disk. Prefer `WriteTo()` when saving reports. It streams JSON and writes HTML in batches. Use `ToHtml()` or `ToJson()` when the caller needs a complete string.

## Reproduce

Run from the repository root in a fresh PowerShell session with the .NET 10 SDK.

```powershell
dotnet build tools/Performance -c Release
$env:DOTNET_TieredCompilation = '0'
dotnet tools/Performance/bin/Release/net10.0/Performance.dll
```

The fixture runs synchronous in-memory 204 and 403 responses through the recording handler. Each suite uses 1,000 distinct IDs in reverse order. The benchmark checks that the suite passes. It measures managed bytes allocated on the calling thread using `GC.GetAllocatedBytesForCurrentThread()`. This does not measure peak memory, production request latency, database access or network traffic.

Each process discards three warmup batches and reports the median of eleven measured batches per operation. The table uses the median of five process results per version, using the same benchmark binary in the order 6, 7, 7, 6, 6, 7, 7, 6, 6, 7. The comparison used the optimized local preview.6 package. Its binary and the run logs are local artifacts excluded from Git. The fixture exercises behavior checks with no optional path comparison or handler attribution. Timing varies with machine load and filesystem activity.
