# ADR-006: No token passthrough; credential strategy

- Status: Accepted
- Date: 2026-12-02

## Context

The access token a client sends was issued for the gateway (audience = canonical URI). Forwarding it makes the
gateway a confused deputy: the downstream API would accept a token not meant for it, and a leaked token would
open more than the gateway. The MCP specification forbids token passthrough.

## Decision

- The incoming token never leaves the gateway. Each connector chooses a credential mode:
  - `None`: anonymous (public Northwind demo),
  - `ClientCredentials`: the gateway's own identity,
  - `TokenExchange`: RFC 8693 exchange for a token with the downstream audience and minimal scopes.
- Credentials are obtained through `IConnectorCredentialProvider`; only connectors and identity adapters see
  credential types.
- The raw caller token is available only through `ISubjectTokenAccessor` as a `SecretString`, and only
  `TokenExchangeCredentialProvider` may use it (architecture test).
- Exchanged tokens are cached per issuer, subject, audience and scopes, never across users, and expire before `exp`.

## Consequences

- A protected fake OData server in the TestKit rejects the incoming token and accepts only exchanged tokens;
  integration tests prove that.
- Token exchange needs IdP support: Keycloak standard token exchange works (without `act` claim); Auth0 needs
  custom token exchange (see `docs/token-exchange.md`).
