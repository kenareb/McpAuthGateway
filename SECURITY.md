# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately** through
[GitHub security advisories](https://github.com/kenareb/McpAuthGateway/security/advisories/new), not as a public
issue. Include the affected commit, a description, and steps to reproduce. Never include real tokens, secrets or
personal data. You can expect a first answer within a week.

Reports about the following are especially welcome:

- a way to receive data the PDP did not permit (fields, rows, related entities), for example by bypassing the OData
  query guard, the row-constraint rewriting or the response guard;
- the caller's token reaching the downstream API, logs, audit events or tool results;
- a failure path that grants access instead of failing closed;
- token confusion between identity providers (issuer or audience mix-up).

## Supported versions

This is a skeleton and demo repository. Only the latest commit on `main` receives fixes.

## Before running it outside your machine

The defaults are for local demos:

- `appsettings.Development.json` exposes denied field names to the model (`ExposeDeniedAttributes=true`) and accepts
  Keycloak metadata over plain HTTP. Do not use the Development environment in production.
- The in-memory PDP and `demo-policy.json` are a reference, not an authorization system. Plug in your own PDP
  (see `src/AuthAdapters/McpAuthGateway.AuthAdapters.Template`).
- Secrets (Auth0 client secrets, the gateway client secret, Keycloak passwords) belong in user secrets, environment
  variables or a secret store; never in configuration files of the repository. `docker/.env` is git-ignored.
- Run the gateway behind TLS and set `Gateway:CanonicalUri` to its public HTTPS URL; the audience of every accepted
  token must match it.

The threat model is in [docs/threat-model.md](docs/threat-model.md).
