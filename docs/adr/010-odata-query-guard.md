# ADR-010: OData query guard: parse and rebuild

- Status: Accepted (AST combination verified in Spike 0)
- Date: 2026-12-02

## Context

The OData tools accept query options written by the model (`filter`, `select`, `orderby`, `expand`, `top`, ...).
Passing these strings on would allow injection, filter oracles, expensive queries and access beyond the slice.

## Decision

- Parse every option with `Microsoft.OData.Core` (`ODataQueryOptionParser`) against an embedded EDM snapshot of the
  slice, case-sensitive.
- Validate against allowlists: only slice entity sets and classified properties; no `$apply`, `$search`, `$compute`,
  lambda operators, navigation paths in filters, parameter aliases or `select=*`; a small set of functions; limits
  for `top`, `skip`, filter nodes, orderby fields, expand depth and argument length.
- Filter operators are an allowlist too: comparisons (`eq`, `ne`, `gt`, `ge`, `lt`, `le`), `and`, `or`, `not` and
  `in` with a list of constants. Arithmetic (`add`, `sub`, `mul`, `div`, `mod`), negation and `has` are rejected.
- Compute the access footprint from the syntax tree.
- Rebuild the request from the validated tree with `ODataUri.BuildUri`; raw strings never reach the service.
  Paging uses an opaque cursor that carries only the server's paging state (`$skiptoken` and the `$top`/`$skip` of
  the next link, since services differ in how they count them); `$top` from a cursor can only lower the caller's.
  The cursor is not signed and therefore treated as caller input: its `$top`/`$skip` are bounded by
  `MaxTop`/`MaxSkip` like the `top`/`skip` arguments.

## Consequences

- The guard is the main attack surface; it is covered by example tests, CsCheck property tests (no unexpected
  exceptions, idempotent normalization, every filtered property counted) and a 90 % branch-coverage gate in CI.
- Supporting a new OData feature requires an explicit allowlist change.
