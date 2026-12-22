# McpAuthGateway

[![CI](https://github.com/kenareb/McpAuthGateway/actions/workflows/ci.yml/badge.svg)](https://github.com/kenareb/McpAuthGateway/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE.md)

A skeleton of an **MCP server that acts as a policy enforcement point (PEP)** for LLM applications, built on .NET 11.

- MCP clients connect over Streamable HTTP with OAuth tokens from **Keycloak or Auth0** (both at the same time,
  selected by the token's issuer).
- Every tool call is checked by an **external policy decision point (PDP)**: a coarse check per tool, then a
  fine check per field after the arguments have been analyzed. Adapters for **Open Policy Agent** (Rego) and
  **OpenFGA** (ReBAC) ship next to an in-memory reference PDP; all three decide the demo matrix identically.
- Only after a `Permit` does the gateway call the downstream API, an **OData v4 service** (demo: a Northwind slice).
  The OData query the model writes is parsed, checked against allowlists and **rebuilt from the syntax tree**.
  Row constraints from the PDP are merged into the query (**query rewriting**), and a response guard projects the
  result onto the permitted fields.
- The caller's token is **never passed through** to the downstream API. A connector calls it anonymously, with
  client credentials, or with a token from **RFC 8693 token exchange**.

The repository shows architecture rather than features: ports and adapters, fail-closed semantics and architecture
tests. Details are in [docs/architecture.md](docs/architecture.md) and the [ADRs](docs/adr/README.md).

Read more about this project in my blog posts: [MCP Auth Gateway](https://blog.beranek.de/2026/12/05/mcp-auth-gateway/) and [MCP with Token Exchange](https://blog.beranek.de/2026/12/19/mcp-with-token-exchange-how-the-downstream-api-knows-who-is-asking/). A detailed description of the REGO expressions used for OPA can be found on the blog post [The Policies Explained](https://blog.beranek.de/2026/12/22/mcp-auth-gateway-the-policies-explained/).

```mermaid
flowchart LR
    L["LLM app<br/>(MCP client)"] -- "Bearer token, tool arguments" --> G["McpAuthGateway<br/>(PEP)"]
    G -- "subject, action, attributes" --> P["PDP"]
    P -- "Permit + row constraints / Deny" --> G
    G -- "rebuilt OData query" --> D["OData API<br/>(Northwind)"]
    I["Keycloak / Auth0"] -. "tokens, JWKS" .- G
```

## Quickstart (Docker, about 5 minutes)

Prerequisites: Docker, PowerShell 7 or Windows PowerShell 5.1. The gateway calls the public Northwind service, so
it needs internet access.

1. Create the local secrets file and replace the four `change-me` values with passwords of your choice:

   ```powershell
   Copy-Item docker/.env.example docker/.env
   ```

2. Start Keycloak (with the `mcp` realm, demo users and roles) and the gateway:

   ```powershell
   docker compose -f docker/docker-compose.yml up -d --build
   ```

3. Run the smoke test. It signs in a demo user, lists the tools that user can see, and calls one:

   ```powershell
   ./tools/smoke-test.ps1 -User bob
   ./tools/smoke-test.ps1 -User carol -Arguments '{"select":"ProductName,UnitPrice"}'
   ```

   bob (`sales`) sees customers, articles and prices. carol (`viewer`) sees articles only and is told that
   `Products.UnitPrice` is not available to her.

4. Connect your own MCP client to `http://localhost:8080/mcp`. An unauthenticated request gets `401` with a link
   to the protected resource metadata (RFC 9728); the client then signs in at Keycloak (public client `mcp-client`,
   authorization code with PKCE, redirect to `http://localhost/*` or `http://127.0.0.1/*`). The demo users are
   alice, bob, carol and dave, with the password `MCPGW_DEMO_PASSWORD` from `docker/.env`.

To decide with Open Policy Agent or OpenFGA instead of the in-memory PDP, set `MCPGW_PDP=Opa` (or `OpenFga`) in
`docker/.env` and add the profile: `docker compose -f docker/docker-compose.yml --profile opa up -d --build` (or
`--profile openfga`). The smoke test gives the same results. If port 8080 is taken, set `MCPGW_GATEWAY_PORT` and pass
`-Gateway http://localhost:<port>/mcp` to the smoke test.

To see token exchange and a downstream API that checks tokens and rights itself, add `--profile protected`: a second
gateway instance on port 8089 with its own audience, in front of a protected Northwind service. See
[the demo in docs/token-exchange.md](docs/token-exchange.md#demo-a-downstream-api-that-checks-for-itself).

Stop the stack with `docker compose -f docker/docker-compose.yml --profile opa --profile openfga --profile protected down`.

### Demo users

| User | Role | Can see |
|---|---|---|
| alice | `hr` | employees including sensitive fields, articles without prices; no customers |
| dave | `hr_uk` | like `hr`, but only employees with `Country eq 'UK'` (row constraint) |
| bob | `sales` | customers including contact data, articles and prices; no employees |
| carol | `viewer` | articles without prices and stock, only `Discontinued eq false` (row constraint) |

The policy is [src/McpAuthGateway.Host/policies/demo-policy.json](src/McpAuthGateway.Host/policies/demo-policy.json),
served by the in-memory reference PDP; the same matrix exists as Rego for OPA (`policies/opa`) and as an OpenFGA
model with tuples (`policies/openfga`). See [docs/authorization.md](docs/authorization.md).

## Running from source

Prerequisites: .NET SDK 11.0.100 (see `global.json`).

```powershell
docker compose -f docker/docker-compose.yml up -d keycloak
dotnet run --project src/McpAuthGateway.Host
```

The host listens on `http://localhost:8080` and uses `appsettings.Development.json` (Keycloak at
`http://localhost:8180`). Auth0 is configured through user secrets; see [docs/idp-auth0.md](docs/idp-auth0.md).

## Tests

```powershell
dotnet test --solution McpAuthGateway.slnx
```

All tests run without external services: the TestKit provides a token issuer in the Keycloak and Auth0 formats,
a fake OData server and a fake token endpoint. Tests against real services carry `Category=External` and skip
themselves unless enabled (`MCPGW_NORTHWIND_EXTERNAL=1` for the public Northwind service; `MCPGW_KEYCLOAK_URL`,
`MCPGW_DEMO_PASSWORD` and optionally `MCPGW_GATEWAY_CLIENT_SECRET` for the Keycloak of the Compose stack;
`MCPGW_OPA_URL` and `MCPGW_OPENFGA_URL` for the PDP engines; `MCPGW_PROTECTED_URL`, `MCPGW_PUBLIC_URL`,
`MCPGW_NORTHWIND_API_URL` and `MCPGW_PROTECTED_CLIENT_SECRET` for the profile `protected`). Coverage is described in
[CONTRIBUTING.md](CONTRIBUTING.md).

## Repository layout

| Path | Content |
|---|---|
| `src/McpAuthGateway.Core` | Ports, decision model, tool catalog, pipeline, audit; no MCP SDK, ASP.NET Core or OData |
| `src/McpAuthGateway.Host` | Composition root: MCP SDK, multi-issuer JWT, configuration, telemetry |
| `src/IdentityAdapters` | Keycloak and Auth0 profiles (claim mapping), RFC 8693 token exchange client |
| `src/AuthAdapters` | In-memory reference PDP, Open Policy Agent and OpenFGA adapters, template for an HTTP PDP |
| `src/ApiConnectors` | OData base library (query guard, rewriting, response guard) and the Northwind connector |
| `samples` | A protected Northwind service that validates exchanged tokens and asks the PDP itself |
| `tests` | Unit, contract, guard, property-based, architecture, security and integration tests |
| `docker` | Dockerfile, Compose file, Keycloak realm import |
| `docs` | Architecture, ADRs, threat model, IdP, OData, token exchange and authorization guides |

## Documentation

- [Architecture](docs/architecture.md) and [Architecture decision records](docs/adr/README.md)
- [Threat model](docs/threat-model.md)
- [Authorization and the PDP adapters](docs/authorization.md) (InMemory, Open Policy Agent, OpenFGA)
- [OData and the Northwind slice](docs/odata-northwind.md)
- Identity providers: [Keycloak](docs/idp-keycloak.md), [Auth0](docs/idp-auth0.md)
- [Token exchange](docs/token-exchange.md)
- [Spike 0 findings](docs/spike0-findings.md)

## Status

Skeleton v1: read-only OData tools, a reference PDP and adapters for Open Policy Agent and OpenFGA. Not in scope:
write operations, MCP resources and prompts. See [SECURITY.md](SECURITY.md) before running
it anywhere but locally.

## License

[MIT](LICENSE.md). Contributions are accepted under the same license; see [CONTRIBUTING.md](CONTRIBUTING.md).
