# ADR-001: Ports and adapters, MCP SDK only in the host

- Status: Accepted
- Date: 2026-12-02

## Context

The gateway combines four volatile concerns: the MCP protocol and its SDK (young, versioned by spec revision), the
identity providers (Keycloak, Auth0), the authorization system (not yet chosen) and the downstream APIs (OData
today, others later). The security logic, the order of checks and the error semantics should not change when any
of these is swapped.

## Decision

- `McpAuthGateway.Core` holds the domain model, all ports (`IAuthorizationDecisionPoint`, `IAccessFootprintAnalyzer`,
  `IApiConnector`, `IConnectorCredentialProvider`, `IIdentityProviderProfile`, `IAuditSink`, `IToolCatalogContributor`)
  and the protocol-independent `ToolInvocationPipeline`.
- Three adapter families implement the ports: `IdentityAdapters`, `AuthAdapters`, `ApiConnectors`. They reference
  `Core`, never each other. The only exception is the OData base library, which domain connectors may use.
- Only `McpAuthGateway.Host` references the MCP SDK and ASP.NET Core. It is the composition root.
- NetArchTest rules in `McpAuthGateway.Architecture.Tests` enforce the dependency rules.

## Consequences

- The pipeline is tested without HTTP, SDK or OData (unit tests with scripted ports, 100 % branch coverage).
- A new PDP, IdP or API is a new adapter with contract tests, not a change of the core.
- The host contains glue code that maps SDK types to core types; that mapping must stay thin.
