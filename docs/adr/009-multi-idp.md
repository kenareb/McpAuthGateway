# ADR-009: Multiple identity providers selected by issuer

- Status: Accepted (claim paths verified for Keycloak in Spike 0; Auth0 via the probe script)
- Date: 2026-12-02

## Context

The gateway accepts tokens from Keycloak and Auth0 at the same time. The providers differ in role claims
(`realm_access.roles` versus `permissions` or a namespaced claim), subject formats and how they set the audience
(Keycloak needs an audience mapper; Auth0 needs the Resource Parameter Compatibility Profile). A token of one
provider must never be validated with the keys or rules of another (mix-up).

## Decision

- A policy authentication scheme reads the still unvalidated `iss` and forwards to the JwtBearer scheme of exactly
  that provider. Unknown issuers get 401.
- Each scheme validates issuer, signature (own JWKS), lifetime and audience (default: `Gateway:CanonicalUri`).
- Only access tokens are accepted. The profile decides by its IdP's marker (Keycloak: claim `typ` = `Bearer`);
  where the IdP issues RFC 9068 tokens, the header `typ` is checked against the configured `ValidTypes`
  (e.g. `at+jwt`). Other tokens get 401. The audience alone is not enough: an ID token issued to a client whose ID
  equals the audience would pass it.
- An `IIdentityProviderProfile` per provider type maps claims to the neutral `Subject` (issuer, subject ID, tenant,
  client, scopes, roles). Roles are input to the PDP, not decisions.
- The protected resource metadata lists all configured providers as `authorization_servers`.

## Consequences

- Subjects are unique per issuer; the PDP sees `(issuer, subject)`.
- Contract tests run with TestKit tokens in both formats, including mix-up negative tests.
- Provider-specific setup is documented in `docs/idp-keycloak.md` and `docs/idp-auth0.md`.
