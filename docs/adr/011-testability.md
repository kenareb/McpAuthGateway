# ADR-011: Testability without external services

- Status: Accepted
- Date: 2026-12-02

## Context

The gateway depends on identity providers (Keycloak in Docker, an Auth0 tenant), a public OData service without
availability guarantees and a PDP. CI must be reliable, fast and must not need secrets.

## Decision

- `McpAuthGateway.TestKit` provides:
  - a token issuer that signs tokens in the Keycloak and the Auth0 format,
  - a fake OData server over the Northwind slice that evaluates filters, paging and expansions, optionally
    protected by a required downstream token,
  - a fake RFC 8693 token endpoint,
  - a `GatewayFactory` (WebApplicationFactory) that wires these into the real host.
- Integration tests use the real MCP SDK client against the in-process host.
- Tests against real services carry `Category=External` and skip unless environment variables enable them. They are
  excluded from the blocking CI.

## Consequences

- The whole suite runs offline in a few minutes; acceptance scenarios 1–9 run with tokens of both providers.
- The fakes can drift from the real services; the external tests and `tools/smoke-test.ps1` are the counter-check.
