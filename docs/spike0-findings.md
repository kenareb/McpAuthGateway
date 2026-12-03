# Spike 0 – Findings (as of 2026-12-02)

Status: **largely complete**; only Auth0 is still open (requires tenant access).
Environments: Linux VM (first round) and local Windows 10 with .NET SDK 11.0.100 (winget), Docker 29.2.1, Keycloak 26.4.7.

| Question (plan 16.3) | Finding | Consequence |
|---|---|---|
| .NET 11 SDK / NuGet / Docker | SDK 11.0.100 installed on Linux (`dotnet-install.sh`) and Windows (winget), NuGet reachable, Docker available locally. | Build, tests and Keycloak run locally. |
| `Microsoft.OData.Core` / `Edm` on net11.0 | Version 9.0.0 restores, builds and runs. | Risk 7 mitigated. |
| AST-based filter combination | `uri.Filter = new FilterClause(new BinaryOperatorNode(And, userFilter, constraint), rangeVariable)` and `uri.BuildUri(...)` produce `(Country eq 'DE' or LastName eq 'X') and Country eq 'UK'`; the builder adds the parentheses itself. | ADR-010/012: no fallback needed. **Plan correction:** rebuild via the `ODataUri.BuildUri` extension, not via an `ODataUriBuilder` class. |
| C# 15 union types | `public union AuthorizationDecision(Permit, Deny, Indeterminate);` compiles. A `switch` covering all cases has no warning; if a case is missing, the compiler reports **CS8509** naming the missing case. With `TreatWarningsAsErrors` this is a build error. | ADR-004: use union types, no fallback to `abstract record` needed. |
| MCP SDK 2.4.0 – extension points | The package ships `lib/net10.0` (runs on net11.0). Verified with a minimal server and the real SDK client: `WithListToolsHandler`/`WithCallToolHandler` fully replace attribute-based registration; `RequestContext.User` provides the `ClaimsPrincipal`, `RequestContext.Services` the request scope (`IHttpContextAccessor` works). Request filters are available as well (`WithRequestFilters` → `AddListToolsFilter`/`AddCallToolFilter`). A business rejection as `CallToolResult { IsError = true }` reaches the client as a tool error. | ADR-002: handler approach as planned; the pipeline hooks into the two handlers. |
| MCP SDK – auth and resource metadata | `AddAuthentication().AddJwtBearer().AddMcp(o => o.ResourceMetadata = …)` with `DefaultChallengeScheme = McpAuthenticationDefaults.AuthenticationScheme`: without a token the server returns **401** with `WWW-Authenticate: Bearer resource_metadata="…/.well-known/oauth-protected-resource/mcp"` (path-specific per RFC 9728). The metadata contains `resource` and both `authorization_servers`. | No custom metadata endpoint needed; the multi-issuer policy scheme only has to sit in front as authenticate scheme (not verified in the spike; standard ASP.NET Core). |
| MCP SDK – stateless and hybrid mode | `WithHttpTransport(o => o.Stateless = true)`: clients using revision **2026-07-28** and **2025-11-25** both work, each without a session ID; per-role tool filtering works in both versions. | Risk 10 mitigated; adopt the compatibility test in phase 2. |
| Keycloak role claims | Keycloak 26.4.7: `sub` = UUID, `azp` = MCP client, `scope` contains `mcp:tools`, roles under `realm_access.roles` (plus `default-roles-<realm>`, `offline_access`, `uma_authorization`). | Mapping as in plan 9.3; ignore the default roles during mapping or keep them meaningless in the PDP. |
| Keycloak – audience | A client scope with `oidc-audience-mapper` reliably sets `aud` (`included.client.audience` and `included.custom.audience`). The `resource` parameter (RFC 8707) alone was **ignored** (`aud` only `account`; tested with the password grant). | Enforce the audience via mapper as planned (risk 4 confirmed). |
| Keycloak – standard token exchange V2 | Works with `standard.token.exchange.enabled=true`. **Condition:** the client ID of the exchanging gateway must be in the `aud` of the incoming token; otherwise `access_denied: Client is not within the token audience`. Solution: **gateway client ID = `CanonicalUri`**. Resulting token: user's `sub`, `aud = northwind-api`, `azp = gateway`, scope `odata.read` (plus default scopes `profile email`), roles are preserved. **No `act` claim.** | ADR-012 confirmed (Keycloak path feasible). Realm import: gateway client with ID = canonical URI; remove default scopes from the gateway client so that the exchanged token carries only minimal scopes. Delegation (`act`) not available. |
| Auth0 (claims, resource profile, custom token exchange) | Not verified – requires access to the existing tenant. | Open; run locally with `tools/auth0-probe.ps1`. |

Code:
- The throwaway prototypes (OData, union types, MCP SDK) were deleted after evaluation; the findings above are authoritative and feed into the real code in phases 1 and 2.
- `tools/keycloak-probe.ps1` and `tools/auth0-probe.ps1` remain as repeatable IdP checks (see `tools/README.md`).

## Impact on plan and ADRs
- ADR-002: handlers (`WithListToolsHandler`/`WithCallToolHandler`) + `AddMcp` authentication, stateless operation.
- ADR-004: C# 15 union types.
- ADR-010: rebuild via `ODataUri.BuildUri`.
- ADR-012: confirmed; Keycloak token exchange feasible in phase 5, with client ID = `CanonicalUri` and without `act`.
- Plan text 5.x/10.4: `ODataUriBuilder` → `ODataUri.BuildUri`.
