# Architecture

McpAuthGateway is an MCP server that acts as a **policy enforcement point (PEP)**. It accepts MCP requests from
LLM applications, asks an external **policy decision point (PDP)** for every action and calls the downstream API
(an OData v4 service) only after a positive decision. Decisions behind it are recorded as
[ADRs](adr/README.md); the threats it addresses are in the [threat model](threat-model.md).

## Principles

1. **Ports and adapters.** `Core` defines all ports; adapters depend on `Core`, never the other way round.
2. **Protocol-independent core.** The core knows neither the MCP SDK, OData nor ASP.NET Core.
3. **Fail closed.** Errors, timeouts, unknown tools, unknown issuers, missing claims and `Indeterminate` deny.
4. **Defense in depth.** `tools/list` filters (convenience, coarse); `tools/call` enforces (security boundary, fine,
   including attributes). The list is not a security boundary.
5. **No token passthrough.** The incoming token was issued for this server and never reaches the downstream API.
6. **Stateless.** No protocol session, no session store; every instance serves every request.
7. **Never forward raw input.** Tool arguments are parsed, validated and **rebuilt** from the syntax tree.
8. **Declarative tool definitions.** Action, resource type, analyzer and connector operation of a tool are in one place.
9. **Data minimization towards the PDP.** Only subject attributes, action, resource and attribute names; no prompt
   text, no raw tokens.
10. **Auditability.** Every decision records who, what, result, policy version and correlation ID.
11. **Restrict in the request, not afterwards.** Field selection and row constraints are part of the downstream
    request. Filtering the response is only a safety net.

## Building blocks

```mermaid
flowchart TB
    subgraph Host["McpAuthGateway.Host (composition root)"]
        SDK["MCP SDK handlers<br/>tools/list, tools/call"]
        JWT["Multi-issuer JWT<br/>policy scheme by iss"]
        CFG["Options, rate limiting,<br/>OpenTelemetry"]
    end
    subgraph Core["McpAuthGateway.Core"]
        PIPE["ToolInvocationPipeline"]
        CAT["ToolCatalog"]
        PORTS["Ports: IAuthorizationDecisionPoint, IAccessFootprintAnalyzer,<br/>IApiConnector, IConnectorCredentialProvider, IIdentityProviderProfile, IAuditSink"]
        DEC["Decorators: timeout, circuit breaker, decision cache"]
    end
    subgraph Identity["IdentityAdapters"]
        KC["Keycloak profile"]
        A0["Auth0 profile"]
        TX["RFC 8693 token exchange,<br/>client credentials"]
    end
    subgraph Auth["AuthAdapters"]
        MEM["InMemory reference PDP"]
        TPL["HTTP PDP template,<br/>wire format, transport"]
        OPA["Open Policy Agent (Rego)"]
        FGA["OpenFGA (ReBAC)"]
    end
    subgraph Api["ApiConnectors"]
        OD["OData: query guard, rewriting,<br/>response guard, cursor"]
        NW["Northwind: slice, tools,<br/>attribute classification"]
    end
    Host --> Core
    Host --> Identity
    Host --> Auth
    Host --> Api
    Identity --> Core
    Auth --> Core
    Api --> Core
    NW --> OD
```

| Project | Responsibility |
|---|---|
| `Core` | Ports, decision model (`Permit` with row constraints, `Deny`, `Indeterminate` as a C# 15 union), tool catalog, pipeline, audit port, PDP decorators |
| `Host` | Composition root, HTTP, multi-issuer JWT, protected resource metadata, MCP SDK bridge, configuration, telemetry, rate limiting |
| `IdentityAdapters.Keycloak` / `.Auth0` | Provider profiles: claim mapping to `Subject`, audience rules |
| `IdentityAdapters.TokenExchange` | Generic RFC 8693 and client-credentials clients, credential providers, token cache |
| `AuthAdapters.InMemory` | Reference PDP driven by a JSON policy (roles, actions, row constraints) |
| `AuthAdapters.Template` | Commented template for an HTTP PDP; the neutral PDP wire format and the fail-closed HTTP transport shared by the adapters below |
| `AuthAdapters.Opa` | PDP adapter for Open Policy Agent: the wire format becomes OPA's `input`, Rego answers in it; batch rule, policy version rule |
| `AuthAdapters.OpenFga` | PDP adapter for OpenFGA: token roles checked as usersets with `batch-check`, row filters via `list-objects` plus a predicate file |
| `ApiConnectors.OData` | Query guard, footprint analysis, rebuild, row-constraint rewriting, response guard, cursor |
| `ApiConnectors.Northwind` | Demo connector: EDM snapshot, slice, tool definitions, attribute classification |
| `samples/…NorthwindApi` | Not part of the gateway: a protected downstream API for the token exchange demo ([ADR-014](adr/014-protected-northwind-sample.md)) |

The dependency rules are enforced by `McpAuthGateway.Architecture.Tests`: the core references no MCP SDK,
ASP.NET Core or OData; adapter families do not reference each other, and PDP adapters share only the template; only the token exchange credential provider
reads the caller's raw token; credential types stay in the connector and identity layers; audit events carry no
secrets.

## Data flow

Three kinds of data are distinguished: **prompt** (P), **claims and identity** (C) and **data from the API** (D).
Decisions of the PDP are marked E. The label of each edge carries the identifier, so the diagram also reads
without color.

```mermaid
flowchart LR
    U(["User"])
    L["LLM<br/>(incl. MCP client/host)"]
    I["IDP<br/>(Keycloak / Auth0)"]
    G["McpAuthGateway<br/>(PEP)"]
    P["PDP<br/>(authorization system)"]
    D["DownstreamApi<br/>(OData, Northwind)"]

    U -- "P1 user prompt" --> L
    U -- "C1 login and consent" --> I
    I -- "C2 access token (claims)" --> L
    L -- "C3 bearer token (claims)" --> G
    G -- "C4 signing keys (JWKS)" --> I
    G -- "C5 subject attributes from claims" --> P
    P -- "E1 Permit (with row constraints) / Deny" --> G
    L -- "P2 tool arguments (derived from the prompt)" --> G
    G -- "C6 token exchange request (RFC 8693, optional mode)" --> I
    I -- "C7 downstream token" --> G
    G -- "D1 validated OData query (incl. constraints)" --> D
    D -- "D2 data from the API" --> G
    G -- "D3 tool result (response guard)" --> L
    L -- "D4 answer with data" --> U

    linkStyle 0,7 stroke:#2563eb,stroke-width:2px
    linkStyle 1,2,3,4,5,8,9 stroke:#d97706,stroke-width:2px
    linkStyle 6 stroke:#6b7280,stroke-width:2px
    linkStyle 10,11,12,13 stroke:#059669,stroke-width:2px
```

| Identifier | Color | Meaning | Notes |
|---|---|---|---|
| P1, P2 | blue | Prompt and tool arguments derived from it | The gateway **never sees the raw prompt**, only the arguments generated by the LLM (P2). They are untrusted. |
| C1–C7 | orange | Identity, tokens, claims | The client layer holds the token; it does **not** enter the model's context window. The PDP receives subject attributes only (C5), never the raw token. C6/C7 are skipped when the downstream API is public (Northwind demo) or the `TokenExchange` mode is off; with `ClientCredentials`, C7 carries only the gateway's identity. |
| E1 | gray | Decision of the authorization system | Fail closed on errors or timeouts. `Permit` may carry **row constraints** that the gateway merges into D1 (query rewriting). |
| D1–D4 | green | Data from the downstream API | **D3/D4 bring data into the LLM context.** Restrictions must therefore be part of the request before D1; the response guard in D3 is only a safety net. |

## Requests over time

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant L as LLM (incl. MCP client)
    participant I as IDP (Keycloak / Auth0)
    participant G as McpAuthGateway
    participant P as PDP
    participant D as DownstreamApi (OData)

    rect rgb(243, 244, 246)
    Note over U,D: Phase A - discovery and sign-in (once, or when the token expires)
    L->>G: POST /mcp (without token)
    G-->>L: 401 with WWW-Authenticate (resource_metadata)
    L->>G: GET /.well-known/oauth-protected-resource/mcp
    G-->>L: resource and authorization_servers (Keycloak, Auth0)
    L->>I: GET authorization server metadata
    I-->>L: endpoints and supported features
    U->>I: login and consent (authorization code with PKCE, resource = gateway URL)
    I-->>L: access token (JWT with claims: iss, sub, aud, scope, roles)
    end

    rect rgb(239, 246, 255)
    Note over U,D: Phase B - prompt and filtered tool list
    U->>L: Prompt - which articles cost more than 50 euros
    L->>G: tools/list (bearer token)
    opt JWKS not cached
        G->>I: GET JWKS
        I-->>G: signing keys
    end
    G->>G: validate token (iss, aud, exp, signature), map claims to subject
    G->>P: CheckBatch (subject attributes, action per tool, coarse)
    P-->>G: Permit or Deny per tool
    G-->>L: filtered tool list
    L->>L: evaluate prompt and tool descriptions, plan the tool call
    end

    rect rgb(240, 253, 244)
    Note over U,D: Phase C - tool call with an OData query
    L->>G: tools/call articles_query (arguments: filter, select, top)
    G->>G: validate token, build subject
    G->>P: coarse check (subject attributes, tool action)
    P-->>G: Permit or Deny
    G->>G: query guard - parse and validate OData, compute the access footprint
    G->>P: fine check (subject attributes, action, resource, attributes)
    P-->>G: Permit (with row constraints) or Deny with reason code
    alt Deny, Indeterminate or invalid query
        G-->>L: neutral tool error (no internal reasons)
        G->>G: audit event
    else Permit
        opt downstream API protected (ClientCredentials or TokenExchange mode)
            G->>I: token exchange or client credentials (minimal scopes)
            I-->>G: downstream token (audience = DownstreamApi)
        end
        G->>G: merge row constraints into the query (query rewriting)
        G->>D: GET /Products with select, filter (user filter and constraint) and top, rebuilt from the syntax tree
        D-->>G: OData JSON (value, nextLink)
        G->>G: response guard (project onto permitted attributes), nextLink to cursor, host check, audit event
        G-->>L: tool result (data from the API)
    end
    L->>U: answer in natural language
    end
```

Notes:

- The coarse check before the query guard keeps unauthorized callers from learning about the schema or tool
  behavior through validation errors.
- Both PDP calls can be served from the decision cache; the fine check is the security-relevant one.
- Phase A runs between the LLM application, the gateway and the IdP; the model sees neither token nor login.
- Field and row restrictions are part of the query **before** it is sent. The response guard does not filter rows
  away; it drops unexpected fields and fails closed when a row violates a constraint or lacks a constraint field.

## Runtime behavior

### `tools/list`

1. The host validates the JWT (signature, issuer, audience, lifetime). The provider profile chosen by `iss` maps the
   claims to a `Subject`.
2. The pipeline builds one coarse `AuthorizationRequest` per tool (action and resource type, no attributes) and
   sends them with `CheckBatchAsync`.
3. Only tools with `Permit` are returned.
4. An audit event records the number of visible and hidden tools.

### `tools/call`

1. JWT validation and `Subject` as above.
2. Look up the tool; an unknown tool looks exactly like a denied one.
3. **Coarse check** of the tool action. Anything but `Permit` rejects without further analysis.
4. **Analyzer:** validate the input, parse and normalize the query, compute the `AccessFootprint`. Invalid input
   becomes a validation error with a hint the model can act on.
5. **Fine check** with resource and all `AttributeRef`s. `Permit` may carry `RowConstraint`s.
6. Only on `Permit`: get a credential through `IConnectorCredentialProvider` (`None`, `ClientCredentials` or
   `TokenExchange` per connector), then call the connector with the **normalized** arguments and the
   **constraints**. A constraint the connector cannot apply fails the call.
7. **Response guard:** project the result onto the permitted attributes and drop unexpected fields.
8. Shape the result and write the audit event (also on deny), including the applied constraints.

### Error semantics

| Situation | Response | Internal |
|---|---|---|
| Token missing, invalid, wrong audience, unknown issuer | HTTP 401 with `WWW-Authenticate` pointing to the resource metadata | security log |
| Token valid, required claim missing | HTTP 403 | security log |
| Too many requests from one subject | HTTP 429 | metric |
| Tool unknown, or coarse `Deny` | tool error "The tool is not available." | audit |
| Invalid query (unknown property, `top` too large, forbidden construct) | tool error with a correctable hint | audit |
| Fine `Deny` (attributes) | neutral tool error; field names only with `ExposeDeniedAttributes=true` | audit with reason code and attributes |
| `Indeterminate` (PDP down, timeout, circuit open) | neutral tool error | metric, audit |
| Downstream error, unexpected response, foreign `nextLink` | tool error "The downstream call failed." without details | trace and log with correlation ID |

Business rejections are tool execution errors (`isError: true`); JSON-RPC errors are reserved for protocol
violations.

## Cross-cutting concerns

- **Decision cache:** short-lived (seconds), keyed by issuer, subject, action, resource, attributes and context;
  invalidated by the policy version; never caches `Indeterminate`.
- **Resilience:** PDP calls are wrapped in a timeout and a circuit breaker; the downstream HTTP client has a total
  timeout, one retry, a circuit breaker and an attempt timeout. A failing PDP means deny; there is no break-glass mode.
- **Rate limiting:** fixed window per issuer, subject and client (`Gateway:RateLimit`). It runs after authentication
  and protects the expensive part (PDP, downstream API, token exchange). Requests without a valid token are rejected
  with 401 before it, at little cost: no PDP or downstream call, JWKS refreshes for unknown key IDs are throttled by the
  JWT handler. Flooding with such requests, and per-IP limits, belong to the ingress (reverse proxy, WAF).
- **Health endpoints:** `/healthz` and `/readyz` are anonymous and not rate-limited; `/readyz` asks the PDP and the
  identity providers (mostly from caches). Expose them only to the internal network or the orchestrator.
- **Audit and observability:** audit events carry time, correlation ID, issuer, subject, client, tool, action,
  attributes, decision, reason code, policy version, applied constraints and duration; never tokens or filter
  values. Spans: `authz.check.coarse` → `tool.analyze` (`odata.guard`) → `authz.check.fine` → `connector.invoke`.
  Metrics: decisions by result, PDP latency, guard rejections, cache hits.
