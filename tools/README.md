# Tools

| Script | Purpose |
|---|---|
| `smoke-test.ps1` | End-to-end check of the Docker Compose stack: signs in a demo user, lists the visible tools and calls one (see the README quickstart). |
| `coverage-summary.ps1` | Line and branch coverage per class from a Cobertura report, with an optional minimum (used by CI). |

# IdP probe scripts

Local scripts that verify the assumptions about the identity providers (findings in `docs/spike0-findings.md`). Tokens and secrets are never printed.

| Script | Purpose |
|---|---|
| `keycloak-probe.ps1` | Starts Keycloak in Docker (container `mcp-kc-spike`), creates realm, scopes, clients and a test user, and checks claims, audience, `resource` and standard token exchange. Passwords are generated randomly. Remove the container afterwards with `docker rm -f mcp-kc-spike`. |
| `auth0-probe.ps1` | Checks metadata, the Resource Parameter Compatibility Profile, claim shapes and custom token exchange in the existing tenant. Result in `tools/out/auth0-findings.json` (git-ignored). |

# Auth0

The script runs locally. You sign in yourself in the browser.

## Prepare the tenant

1. Create an **API**: identifier = `http://localhost:5199` (canonical URI used by the probe).
   - Enable RBAC and "Add Permissions in the Access Token".
   - Create permissions, e.g. `employee:list`, `article:list`.
2. **Tenant settings → Advanced**: enable "Resource Parameter Compatibility Profile" and "Include Issuer in Authorization Responses".
3. **Application** for the MCP client: type *Native*, allowed callback URL `http://localhost:8765/callback`, grant "Authorization Code".
4. **Role** `hr` with the API permissions, a **test user** (e.g. alice) with that role.
5. Optional, for custom token exchange:
   - Downstream API, e.g. identifier `https://northwind-api.example.com` with scope `odata.read`.
   - Gateway application (regular web app/M2M) with access to the downstream API.
   - Custom Token Exchange profile with its own `subject_token_type` (e.g. `urn:mcp-gateway:access-token`) and the corresponding Action. If the plan or release stage does not allow this, that is exactly the finding.

## Run

```powershell
$env:AUTH0_DOMAIN = 'YOUR-TENANT.eu.auth0.com'
$env:AUTH0_CLIENT_ID = '<client ID of the native app>'
$env:AUTH0_AUDIENCE = 'http://localhost:5199'
# optional, custom token exchange:
$env:AUTH0_GATEWAY_CLIENT_ID = '<client ID of the gateway app>'
$env:AUTH0_GATEWAY_CLIENT_SECRET = '<secret, set locally only>'
$env:AUTH0_CTE_SUBJECT_TOKEN_TYPE = 'urn:mcp-gateway:access-token'
$env:AUTH0_DOWNSTREAM_AUDIENCE = 'https://northwind-api.example.com'
$env:AUTH0_DOWNSTREAM_SCOPE = 'odata.read'
.\tools\auth0-probe.ps1
```

Two sign-ins open one after the other: first with `resource=`, then with `audience=`. The second one usually completes without new input thanks to the existing session.

## What is checked

| Check | Where to see it |
|---|---|
| Resource profile active | `login_resource.access_token_claims.aud` contains the canonical URI (without the profile: no JWT or wrong audience) |
| Issuer in callback | `login_resource.iss_in_callback` is set |
| Claim paths | `sub` (`auth0|…`), `azp`, `scope`, `permissions`, possibly a `namespaced` role claim |
| Token exchange advertised | `metadata.token_exchange_advertised` |
| Custom token exchange | `token_exchange[*].claims` or `error` (plan, profile, Action) |
| DCR / CIMD | `metadata.registration_endpoint`, `metadata.client_id_metadata_document_supported` |

The result file contains only claims, no tokens. The `sub` values are the IDs of your test users.
