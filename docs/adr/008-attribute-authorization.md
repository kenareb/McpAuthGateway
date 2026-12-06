# ADR-008: Field authorization: deny instead of partial results

- Status: Accepted
- Date: 2026-12-02

## Context

An OData query touches individual fields through `select`, `filter`, `orderby` and `expand`. Some fields need more
rights than others (`Products.UnitPrice` needs `price:read`). When a query touches a field the caller may not use,
the gateway can either drop the field silently or reject the call.

## Decision

- The analyzer reports every touched field as an `AttributeRef` with its usage and required action. Filtered and
  sorted fields count as access, so that filter oracles (`UnitPrice gt 50`) cannot reveal hidden values.
- Fields the connector reads without the caller naming them count as access too. For OData lists these are the key
  fields (usage `Paged`, see [ADR-010](010-odata-query-guard.md)): sort tie-breaker and skip token, whose values reach
  the caller in the cursor. A denied paging key gets its own hint instead of "remove these fields".
- If any attribute is denied, the whole call is denied. There are no silent partial results.
- `Gateway:ExposeDeniedAttributes` controls whether the denied field names reach the model: default `false`,
  demo configuration `true`, so the model can correct the query itself.
- Without `select`, a default select of uncritical fields is used, never "all properties".

## Consequences

- The model gets a clear, correctable error instead of incomplete data it might misinterpret.
- With `ExposeDeniedAttributes=true`, field names of the schema are revealed to callers who already hold the tool
  action; that is acceptable for the demo and off by default.
