# Identity provider: Auth0

The `auth0` profile (`McpAuthGateway.IdentityAdapters.Auth0`) maps Auth0 access tokens to a `Subject`.
Auth0 runs as a SaaS tenant, so the standard CI only exercises the profile with Auth0-shaped test tokens
(`TestTokenIssuer.CreateAuth0Token`); this guide covers the manual setup of an existing tenant.

> **Never** put tenant credentials or client secrets into the repository or a chat. Use
> `dotnet user-secrets` locally and GitHub environment secrets for the manual workflow.

## Tenant setup (step by step)

1. **API** (Applications → APIs → Create API)
   - Name: `McpAuthGateway`
   - Identifier: the gateway's canonical URI, e.g. `http://localhost:8080/mcp` for local tests
     (must match `Gateway:CanonicalUri` exactly; it becomes the `aud` claim).
   - Signing algorithm: RS256.
   - RBAC settings: enable **RBAC**; optionally **Add Permissions in the Access Token**.
   - Permissions: `mcp:tools` (scope requested by MCP clients).
2. **Tenant settings → Advanced**: enable **Resource Parameter Compatibility Profile** and
   **Include Issuer in Authorization Responses**. Without the profile, MCP clients that send the RFC 8707
   `resource` parameter receive an opaque token or a token with the wrong audience.
3. **Roles** (User Management → Roles): `hr`, `sales`, `viewer`, `hr_uk`.
4. **Users**: alice → `hr`, bob → `sales`, carol → `viewer`, dave → `hr_uk` (same demo identities as in Keycloak).
5. **Post-login Action** that copies the roles into a namespaced claim (Actions → Library → Build custom):
   ```js
   exports.onExecutePostLogin = async (event, api) => {
     api.accessToken.setCustomClaim('https://mcp-gateway.example.com/roles', event.authorization?.roles ?? []);
   };
   ```
   Deploy it and add it to the **Login** trigger. The namespace is arbitrary but must be an absolute URI
   and match `RoleClaim` in the gateway configuration.
6. **Application** for the MCP client: type *Native* or *Single Page Application* (public client, PKCE),
   allowed callback URLs of the MCP client (e.g. `http://localhost:6274/oauth/callback` for MCP Inspector),
   grant types *Authorization Code* and *Refresh Token*. Dynamic client registration is not required for the demo.

## Gateway configuration (user secrets)

```powershell
cd src/McpAuthGateway.Host
dotnet user-secrets set "Gateway:Identity:Providers:1:Name" "auth0"
dotnet user-secrets set "Gateway:Identity:Providers:1:Type" "auth0"
dotnet user-secrets set "Gateway:Identity:Providers:1:Issuer" "https://<tenant>.<region>.auth0.com/"
dotnet user-secrets set "Gateway:Identity:Providers:1:RoleClaim" "https://mcp-gateway.example.com/roles"
```

Index `1` keeps the Keycloak provider from `appsettings.Development.json` at index `0`, so both IdPs are
trusted at the same time; the gateway picks the validation scheme by the token's `iss`.

| Option | Default | Meaning |
|---|---|---|
| `Issuer` | – | exact `iss`, **with** the trailing slash Auth0 uses |
| `Audience` | `CanonicalUri` | expected `aud` (the API identifier) |
| `RoleClaim` | – | namespaced roles claim set by the Action |
| `TenantClaim` | – | claim that becomes `Subject.TenantId` (e.g. `org_id` with Auth0 Organizations) |
| `ValidTypes` | – | accepted JWT header `typ` values; set `at+jwt` when the API uses the RFC 9068 token profile |

Auth0 marks the token type only with the **RFC 9068 access token profile** (API settings → *Token Profile*), which
writes `typ: at+jwt` into the header; the default profile writes `JWT` into access and ID tokens alike. With the
RFC 9068 profile, set `ValidTypes` to `at+jwt` so ID tokens are rejected with 401
(`dotnet user-secrets set "Gateway:Identity:Providers:1:ValidTypes:0" "at+jwt"`). With the default profile, ID tokens
are kept out by the audience (their `aud` is the client ID, not the API identifier) and by the mandatory `azp`.

## Claim mapping

| `Subject` | Auth0 claim |
|---|---|
| `Issuer` | `iss` (must equal the configured issuer) |
| `SubjectId` | `sub` (`auth0|…`, `google-oauth2|…`, or `<client>@clients` for client credentials) |
| `ClientId` | `azp`, fallback `client_id` |
| `Scopes` | `scope` (space separated) |
| `Roles` | union of `permissions` (RBAC) and the configured `RoleClaim` |
| `TenantId` | optional `TenantClaim` |

Prefer the namespaced roles claim: it carries role names, while `permissions` carries API permissions such
as `mcp:tools`. Permission names that do not match a policy role have no effect in the PDP.

## Verification status

The claim paths above follow Auth0's documented behaviour; they have **not** yet been verified against the
existing tenant (see [spike0-findings.md](spike0-findings.md)). Run [`tools/auth0-probe.ps1`](../tools/README.md)
locally to confirm the audience with the compatibility profile, the issuer in the callback, and the claim shapes.

## Manual end-to-end checklist

1. Configure the tenant and the user secrets as above.
2. Start the gateway: `dotnet run --project src/McpAuthGateway.Host`.
3. Connect an MCP client to `http://localhost:8080/mcp`; the protected resource metadata lists both
   authorization servers. Choose Auth0, sign in as alice, call `tools/list` and `tools/call`.
4. Sign in as carol: only `viewer` tools are listed.
5. Optional: decode the access token locally (never paste it into online tools) and check `aud`, `iss`
   and the roles claim.
