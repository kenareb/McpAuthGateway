# ADR-007: Decision cache and policy version

- Status: Accepted
- Date: 2026-12-02

## Context

`tools/list` asks for one decision per tool and every `tools/call` asks twice. A remote PDP adds latency and load.
Caching decisions must not outlive a policy change or mix up callers.

## Decision

- `CachingDecisionPoint` decorates any PDP. Entries live for `Gateway:Authorization:DecisionCacheSeconds`
  (default 15 s, 0 disables).
- The key contains issuer, subject, tenant, client, scopes, roles, action, resource, the attribute list and context.
- Each PDP reports a policy version (the InMemory PDP: SHA-256 of the policy file). A different version invalidates
  the cache.
- Only `Permit` (with its constraints) and `Deny` are cached, never `Indeterminate`.

## Consequences

- A revoked right can stay effective for up to the cache lifetime; keep it short.
- A PDP without a version string cannot be invalidated early; the template adapter documents how to report one.
