# Architecture decision records

Format: context, decision, consequences (after Michael Nygard). An accepted ADR is not edited in substance; a later
decision supersedes it with a new ADR.

| ADR | Title | Status |
|---|---|---|
| [001](001-ports-and-adapters.md) | Ports and adapters, MCP SDK only in the host | Accepted |
| [002](002-mcp-sdk-integration.md) | Integration with the MCP SDK 2.x | Accepted |
| [003](003-tool-definitions-in-connectors.md) | Tool definitions live in the connector assemblies | Accepted |
| [004](004-decision-model-union-types.md) | Decision model as C# 15 union types | Accepted |
| [005](005-fail-closed.md) | Fail closed and error semantics | Accepted |
| [006](006-no-token-passthrough.md) | No token passthrough; credential strategy | Accepted |
| [007](007-decision-cache-and-policy-version.md) | Decision cache and policy version | Accepted |
| [008](008-attribute-authorization.md) | Field authorization: deny instead of partial results | Accepted |
| [009](009-multi-idp.md) | Multiple identity providers selected by issuer | Accepted |
| [010](010-odata-query-guard.md) | OData query guard: parse and rebuild | Accepted |
| [011](011-testability.md) | Testability without external services | Accepted |
| [012](012-downstream-enforcement.md) | Enforcement towards the downstream API: query rewriting | Accepted |
| [013](013-opa-and-openfga-adapters.md) | PDP adapters for Open Policy Agent and OpenFGA | Accepted |
| [014](014-protected-northwind-sample.md) | Protected Northwind sample and a second gateway instance | Accepted |
