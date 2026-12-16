# Threat model (short form)

Scope: the gateway as deployed in this repository: MCP over Streamable HTTP, JWT bearer tokens from Keycloak or
Auth0, a PDP behind `IAuthorizationDecisionPoint`, read-only OData downstream. Data flows and trust boundaries are
shown in [architecture.md](architecture.md#data-flow).

## Assets

- Data of the downstream API, in particular personal data (employees, customer contacts) and prices.
- Tokens: the caller's access token, exchanged downstream tokens, the gateway's client secret.
- Integrity of authorization decisions and of the audit trail.

## Trust boundaries

| Boundary | Untrusted input |
|---|---|
| MCP client → gateway | the bearer token (until validated), every tool argument (written by a model that may be prompt-injected) |
| Gateway → PDP | answers (must be well-formed; anything else is `Indeterminate`) |
| Gateway → identity provider | metadata and JWKS (HTTPS outside local development) |
| Gateway → downstream API | responses: extra fields, foreign `nextLink`s, rows outside the constraint |

## Threats and mitigations (STRIDE)

| # | Threat | STRIDE | Mitigation | Verified by |
|---|---|---|---|---|
| 1 | **Token passthrough / confused deputy:** the caller's token reaches the downstream API | E, I | Never forwarded; connectors use `None`, client credentials or RFC 8693 exchange ([ADR-006](adr/006-no-token-passthrough.md)); raw token only as `SecretString` through `ISubjectTokenAccessor`, used only by the exchange provider | protected fake OData server, `SecurityTests`, architecture test, `ProtectedNorthwindExternalTests` |
| 2 | **Audience confusion / multi-IdP mix-up:** a token of IdP A is accepted with the rules of IdP B, or a token for another API is accepted | S | Scheme selected by `iss`; each scheme validates its own issuer, keys and audience (canonical URI) and accepts only access tokens (Keycloak `typ` claim, optional header `ValidTypes` such as `at+jwt`) ([ADR-009](adr/009-multi-idp.md)); every gateway instance has its own audience ([ADR-014](adr/014-protected-northwind-sample.md)) | identity contract tests, mix-up negative tests, token type tests, tokens presented to the other instance |
| 3 | **Prompt injection** through tool results or descriptions steers the model to call tools | E | Rights depend only on subject, action, resource and attributes, never on model text; every call is checked | pipeline tests |
| 4 | **OData injection, filter oracles:** crafted query options read hidden fields or rows | I | Parse, allowlist, rebuild from the syntax tree; filtered and sorted fields count as access ([ADR-010](adr/010-odata-query-guard.md), [ADR-008](adr/008-attribute-authorization.md)) | guard tests, CsCheck property tests |
| 5 | **Privilege escalation through `$expand`** | E, I | Navigation requires the target's rights plus the rights of each expanded field; constraints are applied to expanded entities | `SecurityTests`, scenario tests |
| 6 | **Bypassing row constraints** (key access, `or` precedence, parentheses tricks, `$expand`) | I | Constraint combined with `and` on the syntax tree; key access rewritten as a filtered query; nested constraints for expansions; anything not translatable fails ([ADR-012](adr/012-downstream-enforcement.md)) | property test "constraint always confines the filter", scenarios 6–8 |
| 7 | **Oversized queries / denial of service** | D | Limits for `top`, `skip`, filter nodes, orderby fields, expand depth, argument length; timeouts; rate limiting per subject; circuit breakers. Requests without a valid token never reach the limiter but are rejected with 401 before any PDP or downstream call; unauthenticated floods and per-IP limits are left to the ingress; `/healthz` and `/readyz` stay internal | `SecurityTests` |
| 8 | **SSRF through `nextLink`** | S, I | Only links inside the configured service root are accepted; the client receives an opaque cursor that carries only the paging state (skip token, `$top`, `$skip`; `$top` can only shrink; the cursor is unsigned caller input, so its `$top`/`$skip` are bounded by `MaxTop`/`MaxSkip`) | response guard tests, `SecurityTests` |
| 9 | **Enumeration of tools or schema** | I | Unknown and denied tools produce identical errors; validation happens only after the coarse check | `SecurityTests` |
| 10 | **TOCTOU:** rights change between check and call | E | Fine check immediately before the call; short decision cache invalidated by policy version ([ADR-007](adr/007-decision-cache-and-policy-version.md)); the downstream API may enforce its own rights (token exchange) | cache tests |
| 11 | **Data leaking into the model:** more data than needed reaches the context | I | Restriction in the request; default select instead of all properties; response guard drops unexpected fields and fails on rows outside constraints or without the constraint fields (always requested downstream) | response guard tests |
| 12 | **Faulty policy:** constraint on an unknown property, malformed or unknown answer of an external PDP | D | Policy and OpenFGA row filters validated when loaded (startup fails); OPA and OpenFGA answers parsed strictly, unknown shapes and unknown filter ids are `Indeterminate`; translation fails closed at runtime | InMemory policy tests, OPA and OpenFGA adapter tests |
| 13 | **Token exchange risks:** token leak, cache shared across users, too broad scopes or audience | I, E | `SecretString`; cache key (issuer, subject, audience, scopes), expiry before `exp`; fixed audience and minimal scopes per connector; endpoint errors carry only the OAuth error code | token exchange tests |
| 14 | **PDP outage or slow PDP** | D, E | Fail closed: timeout, circuit breaker, `Indeterminate` = deny; no break-glass mode ([ADR-005](adr/005-fail-closed.md)) | circuit breaker tests, `SecurityTests` |
| 15 | **Sensitive data in logs and audit** | I | Audit events carry attribute names, never values or tokens; filter values are not logged | `SecurityTests` with a capturing logger, architecture test on audit types |
| 16 | **Repudiation:** a decision cannot be traced | R | Audit event per decision with correlation ID, subject, client, action, decision, reason code, policy version, constraints | audit tests |
| 17 | **Secrets in the public repository** | I | Secrets only in user secrets, environment variables or `docker/.env` (git-ignored); enable secret scanning and push protection on GitHub | review, `.gitignore` |
| 18 | **Spoofed or tampered PDP:** a fake OPA or OpenFGA endpoint answers `Permit`, or the policy store is changed | S, T, E | PDP reachable only on an internal network; optional bearer token or pre-shared key (`ApiToken`, from secrets); TLS outside local demos; OpenFGA store name must be unique, model id can be pinned; policy version in every audit event | adapter tests, review |
| 19 | **Data leaking to the PDP** | I | Only subject attributes, action, resource and attribute names (OPA); only role and action names (OpenFGA); no tokens, prompt text or filter values | adapter tests "no token/user id sent" |
| 20 | **Known vulnerabilities in own code, workflows or dependencies** | T, I, E | CodeQL (`security-extended`) for C# and the GitHub Actions workflows on every push, pull request and weekly; vulnerable-package check in CI; dependency review blocks pull requests that add a vulnerable dependency; Dependabot for NuGet, actions and Docker images | `codeql.yml`, `ci.yml` |

## Residual risks

- A compromised gateway can read everything its downstream credential allows. Token exchange plus authorization
  in the downstream API (target picture of ADR-012) reduces this; the Compose profile `protected` shows it.
- With a shared PDP, the downstream API's own check does not catch a mistake in the policy itself (ADR-014).
- `ExposeDeniedAttributes=true` (demo) reveals field names to callers who hold the tool action.
- The gateway has no limit for requests without a valid token; each costs at most a JWT parse and one signature
  check. Without an ingress that limits per IP, such a flood is an ordinary HTTP flood against the gateway.
- Keycloak's brute-force protection (enabled in the demo realm) lets anyone lock a known user out for a while by
  sending wrong passwords; this concerns the IdP, not the gateway.
- The coarse `tools/list` check can show a tool whose call is later denied at field level; accepted by design.
- Keycloak's standard token exchange issues no `act` claim, so the downstream API cannot see that the gateway acted
  on the user's behalf.
