# ADR-012: Enforcement towards the downstream API: query rewriting

- Status: Accepted (confirmed in Spike 0)
- Date: 2026-12-02

## Context

The gateway calls the downstream API with its own identity or anonymously (public Northwind service), so the API
does not know the user. A single OData query can touch many fields, rows and related entities, and every row that
is returned ends up in the model's context. The demo service has no authentication or authorization of its own.

## Decision

1. **Query rewriting is the default.** Field level: only permitted attributes are requested (`$select`, default
   select, attribute check). Row level: together with `Permit`, the PDP returns neutral `RowConstraint`s that the
   connector merges into the query on the syntax tree (`(user filter) and (constraint)`). Key access with a
   constraint becomes a filtered collection query; expanded entities get their constraints nested.
2. **Constraints are neutral and mandatory.** The core knows a small predicate model (`Eq`, `Ne`, `In`, `And`, `Or`,
   `Not`). The translation to OData lives in the connector. A constraint that cannot be applied fails the call.
3. **A response guard is the safety net.** It projects the response onto the permitted attributes, drops
   annotations, checks row constraints on the returned rows, and turns `nextLink` into a cursor after checking the
   host. It does not replace rewriting. The downstream `$select` always includes the fields the constraints refer to
   (they are projected away again), so every row can be judged; a row the guard cannot judge fails the call.
4. **Token exchange (RFC 8693) is prepared** as an optional, additive mode per connector (`Credential=TokenExchange`).
   It never replaces rewriting. Keycloak works; Auth0 is documented and simulated.
5. **Rejected:** filtering after fetching everything as the main mechanism, and passing the user identity in a header.

## Alternatives

| Option | Pros | Cons | Result |
|---|---|---|---|
| A: fetch everything, filter in the gateway | simple | breaks paging, `top` and `count`; fetches unnecessary data; a filter bug exposes everything | safety net only |
| B: query rewriting | only permitted data leaves the API; paging and counts stay correct; works with simple APIs | the gateway must understand the data model and query language | **chosen** |
| C: token exchange only | the API enforces its own rights; audit with the real user | the API must know the rights; IdP support varies; impossible with the public demo | **prepared, additive** |
| D: user identity in a header | simple | forgeable without mTLS or signatures | rejected |
| E: B plus C | two independent enforcement points | more operations and test effort | **target picture** |

## Consequences

- The gateway fetches only permitted data; paging and `$count` stay correct; the core stays OData-agnostic.
- The connector carries the rewriting logic and the risk of bypasses (key access, `$expand`, `or` precedence). This
  is covered by property-based tests (the constraint always confines the rewritten filter), parse-build-parse
  checks and the response guard.
- Obligations: policies are validated when loaded (constraint properties must exist); audit events contain the
  applied constraints; `ISubjectTokenAccessor` is used only by the token exchange provider; the incoming token never
  reaches the downstream API (tested with the protected fake server).
