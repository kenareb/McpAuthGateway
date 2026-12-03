# ADR-013: PDP adapters for Open Policy Agent and OpenFGA

- Status: Accepted
- Date: 2026-12-03

## Context

Until now the gateway shipped only the InMemory reference PDP and a product-neutral HTTP template. Plan phase 8 asks
for adapters to real authorization systems, to show that the port `IAuthorizationDecisionPoint` carries more than a
demo. Two systems were chosen because they stand for the two common models:

- **Open Policy Agent (OPA)**: policy as code (Rego), attribute based; the policy computes the whole answer.
- **OpenFGA**: relationship based (Zanzibar style); it answers "is user U related to object O by relation R?" and
  knows nothing about predicates or row filters.

Both must keep the gateway's rules: fail closed, data minimization, mandatory row constraints, batch decisions for
`tools/list`, and a policy version that keys the decision cache ([ADR-007](007-decision-cache-and-policy-version.md)).

## Decision

1. **Shared building blocks live in `AuthAdapters.Template`:** the neutral wire format (`PdpWireFormat`: request,
   decision, predicates) and the fail-closed JSON transport (`PdpHttpTransport`: bounded retries on transient errors,
   every other failure becomes an error code). `AuthAdapters.Opa` and `AuthAdapters.OpenFga` reference only the
   template and the core; PDP adapters never reference each other (architecture test).
2. **OPA: the policy answers in the wire format.** The adapter posts the neutral request as `input` to a configurable
   rule (`mcpgw/decision`), sends batches to a second rule (`mcpgw/decisions`) in one call and reads the policy version
   from a third rule, refreshed every few seconds. All semantics live in Rego; the adapter only maps transport and
   result. An undefined result is `Indeterminate`.
3. **OpenFGA: roles as usersets, predicates outside.** Roles come from the token and are checked as
   `role:<r>#assignee granted action:<a>`; user ids are never sent. All checks of a request or batch go to
   `batch-check`. Row constraints: OpenFGA lists the `row_filter` objects that apply to each granting role
   (`list-objects`); a JSON file in the gateway maps each filter id to entity type and predicate and is validated
   against the connectors at startup. Unknown filter ids are `Indeterminate`. The policy version is
   `openfga:<store>/<model>`.
4. **Same semantics as the reference PDP.** Action granted by at least one role; every attribute's action by any
   role; constraints only from granting roles, `or` across roles, a granting role without a filter lifts the
   restriction. A parity test runs the whole demo matrix against InMemory, OPA and OpenFGA and requires identical
   decisions.
5. **Product SDKs are not used.** Both adapters speak the documented HTTP APIs with `HttpClient`: no extra dependency,
   the same transport and failure mapping as the template, and the security-relevant parsing stays in our code.

## Alternatives

| Option | Pros | Cons | Result |
|---|---|---|---|
| OPA: a gateway-specific response shape mapped in C# | Rego stays closer to typical OPA policies | two places define the answer; mapping errors could drop constraints | rejected |
| OPA: one call per request instead of a batch rule | simpler Rego | one HTTP call per tool in `tools/list` | rejected; the batch rule is optional (`BatchPath` empty) |
| OpenFGA: check the user with contextual tuples for the roles | user-level grants in OpenFGA possible | user ids leave the gateway; more tuples per call | rejected for v1; possible as an option later |
| OpenFGA: encode predicates in object ids or conditions | no extra file | ids cannot carry nested predicates; conditions evaluate, they do not produce filters | rejected |
| OpenFGA .NET SDK, OPA client libraries | less HTTP code | extra dependencies on preview runtimes; different failure behavior per SDK | rejected |
| Cedar / AWS Verified Permissions | strong ABAC model | no local engine of comparable maturity in the stack; cloud account needed | later |

## Consequences

- The port carries both models without changes to the core. `HttpDecisionPoint` became smaller because the wire
  format and transport moved into shared classes.
- OpenFGA needs two artifacts (model plus tuples in OpenFGA, row filter predicates in the gateway); a filter id
  without a predicate fails closed, a predicate on an unknown property stops the host.
- OpenFGA tuple changes do not change the policy version; they take effect when cached decisions expire
  (`DecisionCacheSeconds`, default 15). `Consistency=HIGHER_CONSISTENCY` bypasses OpenFGA's own check cache.
- OPA's policy version is a Rego rule that must be bumped on every change (or derived from the bundle revision).
- OpenFGA object ids cannot contain `:`; actions are stored with `.` instead (`article:list` →
  `action:article.list`). Names that are not representable grant nothing.
- CI runs `opa test`, `fga model test` and the adapter tests against both engines (`pdp-engines` job).
