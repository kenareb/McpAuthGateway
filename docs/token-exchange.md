# Downstream credentials and token exchange (RFC 8693)

The downstream API never sees the caller's token. Per connector, the gateway uses one of three credential modes
(`Gateway:Connectors:<Name>:Credential`):

| Mode | What the downstream API receives | Use |
|---|---|---|
| `None` | no credentials | public APIs, e.g. the Northwind demo service (default) |
| `ClientCredentials` | a token for the gateway's own identity (OAuth client credentials grant) | APIs that trust the gateway as a whole |
| `TokenExchange` | a token for **the caller**, exchanged at the identity provider, with the connector's audience and minimal scopes | APIs that enforce their own rights (defense in depth) |

Token exchange is **additive** (ADR-012): query rewriting and the response guard stay active in every mode. The
downstream API enforces its own rules as a second, independent check; it never replaces the gateway's.

## Flow

1. The pipeline has already authorized the call (coarse check, analysis, fine check). Denied calls never trigger an
   exchange.
2. The connector asks `IConnectorCredentialProvider` for a credential. `CredentialProviderRouter` dispatches by mode.
3. `TokenExchangeCredentialProvider` reads the caller's token through `ISubjectTokenAccessor`, which only this type may
   use (architecture test), and calls `ITokenExchangeClient`.
4. `Rfc8693TokenExchangeClient` POSTs to the token endpoint of the identity provider:

   ```
   grant_type=urn:ietf:params:oauth:grant-type:token-exchange
   subject_token=<caller's access token>
   subject_token_type=urn:ietf:params:oauth:token-type:access_token
   requested_token_type=urn:ietf:params:oauth:token-type:access_token
   audience=<connector audience>        (or resource=..., see AudienceParameter)
   scope=<connector scopes>
   ```

   The gateway authenticates as its own client (`client_secret_basic` by default, `client_secret_post` optional).
5. The exchanged token is sent as `Authorization: Bearer` to the downstream API.

### Caching

Exchanged tokens are cached per **(issuer, subject, audience, scopes)**, never across users or issuers. An entry lives
at most `CacheSeconds` and always ends 10 seconds before the token expires; tokens that live shorter are not cached.
Client-credentials tokens are cached per (audience, scopes).

### Failure handling (fail closed)

Every error fails the call with the neutral "unavailable" result: unreachable endpoint, timeout, HTTP error, missing
`access_token`, a non-bearer token type, oversized or invalid responses, missing connector settings. Error messages and
logs contain at most the OAuth error code (`invalid_grant`), never tokens, secrets or `error_description`. Tokens are
`SecretString`s and print as `***`.

## Configuration

```jsonc
"Gateway": {
  "DownstreamAuth": {
    "TokenEndpoint": "http://localhost:8180/realms/mcp/protocol/openid-connect/token",
    "ClientId": "http://localhost:8080/mcp",
    // ClientSecret: user secrets or environment only (Gateway__DownstreamAuth__ClientSecret)
    "ClientAuthentication": "ClientSecretBasic",   // or ClientSecretPost
    "AudienceParameter": "Audience",               // or Resource (RFC 8707 URI)
    "TimeoutSeconds": 5
  },
  "Connectors": {
    "Northwind": {
      "BaseUrl": "https://your-protected-odata-service/",
      "Credential": "TokenExchange",               // None | ClientCredentials | TokenExchange
      "DownstreamToken": { "Audience": "northwind-api", "Scopes": [ "odata.read" ], "CacheSeconds": 60 }
    }
  }
}
```

```powershell
dotnet user-secrets set "Gateway:DownstreamAuth:ClientSecret" "<secret>" --project src/McpAuthGateway.Host
```

The public Northwind service accepts no tokens, so the default instance keeps `Credential: None`. Never combine
`TokenExchange` with a service you do not trust: it would receive a token of your user.

## Demo: a downstream API that checks for itself

The Compose profile `protected` adds a second gateway instance and a Northwind service that validates the exchanged
token and asks the same OPA policy again ([ADR-014](adr/014-protected-northwind-sample.md)):

| | `gateway` | `gateway-protected` |
|---|---|---|
| URL | `http://localhost:8080/mcp` | `http://localhost:8089/mcp` |
| Downstream | public Northwind service | `northwind-api` (`samples/McpAuthGateway.Samples.NorthwindApi`) |
| Token exchange | off | on (`MCPGW_PROTECTED_CREDENTIAL`) |
| PDP | InMemory (`MCPGW_PDP`) | OPA, shared with the service (`MCPGW_PROTECTED_PDP`) |
| Audience, gateway client | `http://localhost:8080/mcp` | `http://localhost:8089/mcp` |
| MCP client | `mcp-client` | `mcp-client-protected` |

```powershell
# docker/.env needs MCPGW_PROTECTED_CLIENT_SECRET; run "down" first if Keycloak was started with an older realm file
docker compose -f docker/docker-compose.yml --profile protected up -d --build
./tools/smoke-test.ps1 -User dave -Gateway http://localhost:8089/mcp -Client mcp-client-protected -Tool employees_query -Arguments '{"select":"LastName,Country"}'
docker compose -f docker/docker-compose.yml --profile protected logs northwind-api
```

The service log shows the user's `sub`, the gateway as client, the roles and the decision, never the token. Three things
to try (set the variables in `docker/.env` and run `up -d` again):

1. **The gateway makes a mistake.** `MCPGW_PROTECTED_PDP=InMemory` and
   `MCPGW_PROTECTED_POLICY_FILE=/samples/policies/faulty-gateway-policy.json` give the gateway a wrong policy: no row
   filter for `hr_uk`, and `viewer` may list employees. dave still sees only UK employees, and carol's
   `employees_query` with `{"select":"LastName"}` fails, because the service asks OPA itself.
2. **No token exchange.** `MCPGW_PROTECTED_CREDENTIAL=None`: the service answers 401 and the tool call fails. The
   gateway does not fall back to the caller's token.
3. **Direct access.** `http://localhost:8090/odata/Employees` answers 401, without a token and with the token a user
   presents to the gateway (wrong audience).

The service checks, in this order: signature, issuer, lifetime, `aud` = `northwind-api` and `typ` = `Bearer` (401);
scope `odata.read` and `azp` = the protected gateway (403); the PDP decision for the fields it finds in the query (403,
or 503 if there is no decision). Then it applies the row constraints to its own rows, including expanded ones.

## Identity providers

### Keycloak (verified)

Keycloak 26.4 supports standard token exchange (V2). The realm import (`docker/keycloak/mcp-realm.json`) contains:

- the gateway client `http://localhost:8080/mcp` (confidential, standard token exchange enabled; its secret comes
  from `MCPGW_GATEWAY_CLIENT_SECRET` in `docker/.env`),
- the client of the protected instance, `http://localhost:8089/mcp` (the same, secret `MCPGW_PROTECTED_CLIENT_SECRET`),
- the target client `northwind-api`,
- the client scope `odata.read` with an audience mapper to `northwind-api`.

Findings from the local setup:

- The subject token must contain the gateway client in `aud`. Because the gateway's audience is its canonical URI,
  the gateway client's ID **is** the canonical URI (see [idp-keycloak.md](idp-keycloak.md)).
- `audience=northwind-api` plus `scope=odata.read` yields a token with `aud` = `northwind-api`, the user's `sub`,
  `azp` = the gateway client, and `odata.read` in `scope`.
- The exchanged token carries no `act` claim (no delegation semantics); the downstream API sees the user, and `azp`
  tells it that the gateway asked.
- Only access tokens are accepted as `subject_token_type`.

Check it yourself (Keycloak from `docker compose` running):

```powershell
$env:MCPGW_KEYCLOAK_URL = "http://localhost:8180"
# MCPGW_DEMO_PASSWORD and MCPGW_GATEWAY_CLIENT_SECRET as in docker/.env
dotnet test --project tests/McpAuthGateway.Host.IntegrationTests -- --filter-trait "Category=External"
```

### Auth0 (documented, simulated)

Auth0 offers RFC 8693 only as *Custom Token Exchange*: a token exchange profile with a custom `subject_token_type`
and an Action that must validate the subject token itself and set the user. Availability depends on the plan. In v1
the Auth0 path is documented and covered by the TestKit simulation only; enabling it follows in phase 8. Expect to set
`subject_token_type` to the profile's URI, which the generic client does not yet make configurable.

## Testing

- `tests/McpAuthGateway.IdentityAdapters.Tests/TokenExchangeTests.cs`: request shape (form fields, Basic/Post client
  authentication, `audience`/`resource`, actor token), error mapping without token leaks, response limits, cache keys
  per user and issuer, expiry before the token, fail closed, client credentials, routing.
- `tests/McpAuthGateway.Host.IntegrationTests/TokenExchangeScenarioTests.cs` (scenario 9): end to end with the
  TestKit's `FakeTokenEndpoint` and the **protected** `FakeODataServer`, which accepts only tokens of the issuer with
  audience `northwind-api` and scope `odata.read`. The call succeeds with the exchanged token; the service refuses the
  incoming token sent directly; the downstream request never contains the incoming token; query rewriting still applies.
- `tests/McpAuthGateway.Samples.NorthwindApi.Tests`: the sample service alone: token checks, the fields sent to the PDP,
  row constraints without any filter from the gateway, fail closed.
- `tests/McpAuthGateway.Host.IntegrationTests/ProtectedNorthwindExternalTests.cs`: the Compose profile end to end with
  real tokens (CI job `token-exchange`), including the faulty gateway and tokens presented to the wrong instance.
