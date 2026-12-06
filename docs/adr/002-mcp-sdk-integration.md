# ADR-002: Integration with the MCP SDK 2.x

- Status: Accepted (verified in Spike 0, see `docs/spike0-findings.md`)
- Date: 2026-12-02

## Context

The tools a caller may see and call depend on the caller. Attribute-based tool registration of the
`ModelContextProtocol.AspNetCore` SDK (2.4.0, spec revision 2026-07-28) assumes a static tool set. The gateway must
also authenticate requests, publish protected resource metadata (RFC 9728) and serve clients of revision 2025-11-25.

## Decision

- Register `WithListToolsHandler` and `WithCallToolHandler`; both delegate to the pipeline. The handlers take
  services from the request scope and the already mapped `Subject` from the HTTP context
  (`IHttpContextAccessor` → `Features.Get<RequestIdentity>()`), not the `ClaimsPrincipal` from `RequestContext.User`:
  `SubjectResolutionMiddleware` maps the principal once per request through the issuer's profile (403 on failure,
  before the MCP SDK runs) and keeps the raw token next to it for token exchange.
- Authentication uses `AddAuthentication().AddJwtBearer(...)` per identity provider behind a policy scheme, plus the
  SDK's `AddMcp` handler with `ResourceMetadata`, so that a request without a token gets `401` with
  `WWW-Authenticate: Bearer resource_metadata="…/.well-known/oauth-protected-resource/mcp"`.
- The transport runs stateless (`Stateless = true`): no session IDs, any instance serves any request. Clients of
  revisions 2026-07-28 and 2025-11-25 both work.
- Business rejections are `CallToolResult { IsError = true }`; JSON-RPC errors are reserved for protocol errors.

## Consequences

- No custom metadata endpoint and no session store.
- The SDK ships `net10.0` assets; they run on `net11.0`. An SDK upgrade touches only the host.
- Compatibility with both spec revisions is covered by integration tests with the real SDK client.
