# Identity provider: Keycloak

The gateway is an OAuth 2.1 resource server. Keycloak issues the access tokens; the gateway validates
signature, issuer, audience and lifetime and maps the claims to a `Subject` with the `keycloak` profile
(`McpAuthGateway.IdentityAdapters.Keycloak`).

## Local setup (Docker Compose)

```powershell
Copy-Item docker/.env.example docker/.env   # then replace every "change-me"
docker compose -f docker/docker-compose.yml up -d --wait
```

Keycloak listens on <http://localhost:8180> (admin console: user `admin`, password `KC_ADMIN_PASSWORD`).
The realm `mcp` is imported from [`docker/keycloak/mcp-realm.json`](../docker/keycloak/mcp-realm.json)
on first start. Passwords and client secrets are **not** in the file: the import resolves the
placeholders `${MCPGW_DEMO_PASSWORD}`, `${MCPGW_GATEWAY_CLIENT_SECRET}` and `${MCPGW_PROTECTED_CLIENT_SECRET}` from
`docker/.env`.

To re-import after changing the realm file: `docker compose -f docker/docker-compose.yml down` and `up` again
(Keycloak skips the import if the realm already exists).

## What the realm contains

| Item | Value | Purpose |
|---|---|---|
| Realm | `mcp`, issuer `http://localhost:8180/realms/mcp` | |
| Client scope `mcp:tools` | – | the scope the gateways publish; carries no audience |
| Client `mcp-client` | public, authorization code + PKCE (S256), `mcp:tools` as default scope, audience mapper → `http://localhost:8080/mcp` | the MCP client (e.g. MCP Inspector on port 6274, loopback redirects) |
| Client `http://localhost:8080/mcp` | confidential, no login flows, standard token exchange enabled, only `basic` and `roles` as default scopes, `odata.read` optional | the gateway itself; used for token exchange ([token-exchange.md](token-exchange.md)) |
| Client `mcp-client-protected` | like `mcp-client`, audience mapper → `http://localhost:8089/mcp` | the MCP client of the protected gateway instance |
| Client `http://localhost:8089/mcp` | like the gateway client above, own secret | the protected gateway instance ([token-exchange.md](token-exchange.md)) |
| Client `northwind-api` | confidential, no flows | audience of exchanged downstream tokens |
| Client scope `odata.read` | audience mapper → `northwind-api` | requested during token exchange |
| Realm roles | `hr`, `sales`, `viewer`, `hr_uk` | demo roles of the PDP policy |
| Users | alice → `hr`, bob → `sales`, carol → `viewer`, dave → `hr_uk` | password `MCPGW_DEMO_PASSWORD` |

The audience mapper sits on the MCP client, not on the scope, so a token is valid at one gateway instance only
([ADR-014](adr/014-protected-northwind-sample.md)).

Both MCP clients also allow the password grant (direct access grants) so that scripts and the optional
end-to-end tests can fetch tokens without a browser. **This is for local development only**; disable it in
any shared environment.

### Why the gateway client ID is the canonical URI

Keycloak's standard token exchange (V2) only accepts a subject token whose `aud` contains the client ID of
the exchanging client (`Client is not within the token audience` otherwise). Since the audience of user
tokens must be the gateway's canonical URI (RFC 8707/9728), the gateway client uses that URI as its client ID.
See [spike0-findings.md](spike0-findings.md).

### RFC 8707 `resource` parameter

Keycloak 26.4 ignores the `resource` parameter; the audience is therefore enforced by the audience mapper of
the MCP client. MCP clients that send `resource` still work, because the mapper sets the same value.

## Gateway configuration

`appsettings.Development.json` already points to the compose Keycloak:

```json
"Gateway": {
  "CanonicalUri": "http://localhost:8080/mcp",
  "Identity": {
    "Providers": [
      { "Name": "keycloak", "Type": "keycloak", "Issuer": "http://localhost:8180/realms/mcp", "RequireHttpsMetadata": false }
    ]
  }
}
```

Options of a `keycloak` provider:

| Option | Default | Meaning |
|---|---|---|
| `Issuer` | – | exact `iss` value (no trailing slash for Keycloak) |
| `Audience` | `CanonicalUri` | expected `aud` |
| `MetadataAddress` | `{Issuer}/.well-known/openid-configuration` | override, e.g. a container-internal URL |
| `RequireHttpsMetadata` | `true` | set to `false` only for local HTTP |
| `ClientRolesFrom` | – | additionally map `resource_access.<client>.roles` |
| `RoleClaim` | – | additionally map a flat roles claim |
| `TenantClaim` | – | claim that becomes `Subject.TenantId` |

## Claim mapping

| `Subject` | Keycloak claim |
|---|---|
| `Issuer` | `iss` (must equal the configured issuer) |
| `SubjectId` | `sub` (UUID) |
| `ClientId` | `azp`, fallback `client_id` |
| `Scopes` | `scope` (space separated) |
| `Roles` | `realm_access.roles` (+ optional client roles / flat claim); Keycloak's built-in roles `default-roles-*`, `offline_access` and `uma_authorization` are dropped |
| `TenantId` | optional `TenantClaim` |

A token without `sub` or without `azp`/`client_id` is rejected with **403**; an invalid token with **401**.
Only access tokens are accepted: Keycloak marks the token type in the `typ` claim (`Bearer`, `ID`, `Refresh`), and
anything but `Bearer` gets **401**. This matters because the gateway client's ID equals the audience (canonical URI),
so an ID token issued to that client would pass the audience check.

## Manual end-to-end checklist

1. `docker compose -f docker/docker-compose.yml up -d --wait`
2. Optional automated check with real tokens and JWKS:
   ```powershell
   $env:MCPGW_KEYCLOAK_URL = 'http://localhost:8180'
   $env:MCPGW_DEMO_PASSWORD = '<value from docker/.env>'
   dotnet test --project tests/McpAuthGateway.Host.IntegrationTests -- --filter-trait "Category=External"
   ```
3. Start the gateway (`dotnet run --project src/McpAuthGateway.Host`) and connect an MCP client
   (e.g. MCP Inspector) to `http://localhost:8080/mcp`. The client discovers Keycloak via
   `/.well-known/oauth-protected-resource/mcp`, logs in as alice with PKCE and calls `tools/list` and `tools/call`.
4. Repeat as carol: only the tools permitted for `viewer` are listed.

## Connecting MCP clients

The demo realm does **not** allow dynamic client registration (DCR). Clients use the pre-registered public client
`mcp-client` instead. A client that tries DCR, because it found no client ID in its configuration, fails at Keycloak
with:

```text
Dynamic Client Registration rejected (HTTP 403): {"error":"insufficient_scope","error_description":"Policy 'Allowed Client Scopes' rejected request to client-registration service. Details: Not permitted to use specified clientScope"}
```

The client asks for `mcp:tools` (the scope the gateway publishes in `scopes_supported`), and Keycloak's policy for
anonymous registrations only allows the realm's default scopes. Configure the client ID instead of opening
registration: anonymous DCR would let anyone who reaches Keycloak create clients.

What every client needs (for the protected instance: `http://localhost:8089/mcp` and `mcp-client-protected`):

| Setting | Value |
|---|---|
| Server URL | the gateway's MCP endpoint, e.g. `http://localhost:8080/mcp` |
| Client ID | `mcp-client` (public, no secret, PKCE S256) |
| Scope | none or `mcp:tools`; `mcp:tools` is a default scope of `mcp-client`; the client's audience mapper puts the gateway into `aud` |
| Redirect URI | a loopback URI: `http://127.0.0.1/*`, `http://localhost/*` or `http://localhost:6274/*` (MCP Inspector) |

### Claude Code

```powershell
claude mcp add --transport http --client-id mcp-client --callback-port 8765 northwind http://localhost:8080/mcp
claude mcp add --transport http --client-id mcp-client-protected --callback-port 8766 northwind-protected http://localhost:8089/mcp
```

The client ID belongs to the server entry, so each entry gets a token for its own gateway.

### opencode

In `opencode.jsonc` (project) or the global opencode configuration:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "mcp-auth-gateway": {
        "type": "remote",
        "url": "http://localhost:8080/mcp",
        "oauth": {
          "client_id": "mcp-client",
          "callback_port": 19876,
          "redirect_uri": "http://127.0.0.1:19876/callback"
        }
      }
    }
  }
}
```

- `client_id` takes priority over DCR, so opencode skips the registration.
- No `client_secret`: `mcp-client` is public.
- `redirect_uri` and `callback_port` pin the local callback. The URI must match a redirect URI of `mcp-client`;
  `http://127.0.0.1/*` covers it, as Keycloak accepts any port for the loopback address (RFC 8252). If Keycloak
  answers `Invalid parameter: redirect_uri`, add the exact URI to `mcp-client` in the admin console.
- Sign in with `opencode mcp auth mcp-auth-gateway` or in the TUI with `/mcps`, then log in as a demo user.
  `opencode mcp logout mcp-auth-gateway` removes the stored tokens, e.g. to switch to another demo user.
- When the gateway runs in Docker Compose on another port, change `url` only; the token audience stays the
  canonical URI (`Gateway:CanonicalUri`).

A client that was already registered through DCR keeps its stored client ID. Log out (or delete its stored
credentials) after changing the configuration.
