# Contributing

Thanks for your interest. Issues and pull requests are welcome; for larger changes please open an issue first.

## Contributor License Agreement

Before a pull request can be merged, every author must sign the
[Contributor License Agreement](CLA.md) once. A bot comments on your first pull request; sign by replying with:

```text
I have read the CLA Document and I hereby sign the CLA
```

The signature covers all your future contributions. If the check stays red, comment `recheck`.

Why: the project is released under the MIT License, and that stays so. The CLA lets the maintainer also offer the
project, or parts of it, under other license terms in the future, including commercial ones, without having to
track down every contributor. You keep the copyright in your contributions, and the MIT-licensed releases remain
available to everyone.

## Ground rules

- **Fail closed.** Errors, timeouts, unknown tools, unknown issuers, missing claims and `Indeterminate` deny.
- **No token passthrough.** The caller's token never reaches the downstream API, logs, audit events or results.
- **Never forward raw model input.** Tool arguments are parsed, validated and rebuilt.
- **Respect the layers.** `Core` knows neither the MCP SDK, ASP.NET Core nor OData; adapter families do not reference
  each other. `McpAuthGateway.Architecture.Tests` enforces this.
- English for code, comments, XML docs, documentation, log messages and commit messages.
- Record architecture decisions as ADRs in [docs/adr](docs/adr/README.md).

## Build and test

```powershell
dotnet restore McpAuthGateway.slnx --locked-mode
dotnet build McpAuthGateway.slnx -warnaserror
dotnet test --solution McpAuthGateway.slnx
```

The build treats warnings as errors and enforces the code style of `.editorconfig`. Packages are managed centrally
in `Directory.Packages.props`; after changing a package run `dotnet restore --force-evaluate` and commit the updated
`packages.lock.json` files.

Useful test filters (Microsoft Testing Platform):

```powershell
dotnet test --project tests/McpAuthGateway.ApiConnectors.Tests -- --filter-class "*QueryGuardFuzzTests"
dotnet test --solution McpAuthGateway.slnx -- --filter-not-trait "Category=External"
```

## Coverage

The pipeline and the OData guard must keep at least 90 % branch coverage (checked in CI):

```powershell
dotnet test --project tests/McpAuthGateway.ApiConnectors.Tests -- --coverage --coverage-output-format cobertura --coverage-output odata.cobertura.xml
./tools/coverage-summary.ps1 -Report TestResults/odata.cobertura.xml -Include 'McpAuthGateway.ApiConnectors.OData.*' -ShowGaps
```

Run coverage per test project; with `--solution` every project writes to the same file.

## Adding an adapter

- **PDP:** implement `IAuthorizationDecisionPoint`, derive a test class from `DecisionPointContract`, register it
  with an `AuthorizationProviderRegistration` in the host. `AuthAdapters.Template` is a starting point
  (`PdpWireFormat`, `PdpHttpTransport`); the OPA and OpenFGA adapters are worked examples. Changes to the demo policy
  go into all three versions (`policies/demo-policy.json`, `policies/opa`, `policies/openfga`); the parity test in
  the `pdp-engines` CI job compares them.
- **OData service:** see "Connecting another OData service" in [docs/odata-northwind.md](docs/odata-northwind.md).
- **Identity provider:** implement `IIdentityProviderProfile` and add contract tests with TestKit tokens.
