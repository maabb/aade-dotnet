# Security policy

AADE is a preview. Use a [supported .NET release](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core) with current security updates. The deployment target is .NET 10. The .NET 8 builds exist for compatibility testing only.

## Report privately

Use **Security → Report a vulnerability** on the official GitHub repository when enabled. If the option is missing, ask the maintainer for a private channel in a public issue without including technical details. Include the package and runtime versions, expected and observed behavior, and a minimal example with synthetic data in the private report. Keep credentials, personal information and production traces out of reports.

## Boundaries

The route guard checks endpoint metadata at startup. The host owns authentication and authorization. The testing package belongs in test applications only. Request limits are local to each process. Use upstream DDoS protection and coordinate budgets across replicas. Keep ClamAV current and isolate the scanner. A clean verdict cannot establish that an upload is safe. Keep files outside the web root and restrict access.
