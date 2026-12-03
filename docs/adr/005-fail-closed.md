# ADR-005: Fail closed and error semantics

- Status: Accepted
- Date: 2026-12-02

## Context

The gateway sits between a model that writes untrusted tool arguments and data the user may not see. Every unclear
situation (PDP outage, timeout, unknown tool, unknown issuer, constraint that cannot be applied) needs a defined,
safe outcome. Errors must not let callers enumerate tools or schema.

## Decision

- Everything that is not an explicit `Permit` denies: `Deny`, `Indeterminate`, exceptions, timeouts and an open
  circuit breaker.
- The PDP is wrapped in a timeout (`Gateway:Authorization:TimeoutMs`), a circuit breaker
  (`CircuitBreakerFailures`, `CircuitBreakerSeconds`) and the decision cache. Cancellation by the caller does not count
  as a PDP failure.
- Unknown tools and coarse denials produce the same neutral tool error. Validation errors are only reported after
  the coarse check, so unauthorized callers learn nothing about the schema.
- Authentication problems are HTTP 401 (with resource metadata) or 403; business rejections are tool errors;
  downstream errors are shortened to "The downstream call failed.".
- There is no break-glass mode.

## Consequences

- A PDP outage makes the tools unavailable; availability depends on the PDP. Timeouts and the breaker keep the
  gateway responsive during an outage.
- Error texts are tested for indistinguishability (`SecurityTests`).
