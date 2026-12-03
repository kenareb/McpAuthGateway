# Authorization and the InMemory reference PDP

The gateway decides nothing itself. Every check goes to an `IAuthorizationDecisionPoint` (PDP) through the port in
`McpAuthGateway.Core`; the provider is chosen with `Gateway:Authorization:Provider`. Answers are `Permit` (with
mandatory row constraints), `Deny` (with the denied attributes) or `Indeterminate`, which is treated like `Deny`.
Timeouts and exceptions are `Indeterminate` as well (fail closed).

Every PDP is wrapped, from the inside out, in a timeout (`Gateway:Authorization:TimeoutMs`), a circuit breaker and
the decision cache. After `CircuitBreakerFailures` consecutive failures (default 5; 0 disables the breaker) the breaker
opens for `CircuitBreakerSeconds` (default 30): checks fail fast as `Indeterminate` without reaching the PDP, then a
single trial call decides whether it closes again. Calls cancelled by the client do not count as failures.

`AuthAdapters.InMemory` is the reference PDP: small, deterministic, driven by a JSON policy file. It is meant for
demos, tests and as an example; a production setup plugs in its own PDP (see `AuthAdapters.Template`).

## Policy file

Default: `src/McpAuthGateway.Host/policies/demo-policy.json`. Configure another file with
`Gateway:Authorization:InMemory:PolicyFile` (relative paths resolve against the content root, then the application
directory).

```jsonc
{
  "description": "optional",
  "roles": {
    "hr_uk": {
      "description": "optional",
      "actions": [ "employee:list", "employee:read" ],
      "rows": {
        "Employees": { "property": "Country", "eq": "UK" }
      }
    }
  }
}
```

- `actions`: the actions the role grants, both tool actions (`employee:list`) and attribute actions
  (`employee:read_sensitive`, see the classification in [odata-northwind.md](odata-northwind.md)).
- `rows`: per entity type a row predicate:
  - `{ "property": "P", "eq": v }`, `{ "property": "P", "ne": v }`, `{ "property": "P", "in": [v, ...] }`
  - `{ "and": [ ... ] }`, `{ "or": [ ... ] }`, `{ "not": { ... } }`
  - values are strings, booleans or numbers; the connector converts them to the property's type.
- Comments are allowed. Unknown members, empty actions, malformed predicates, nesting deeper than 8 levels and
  **constraints on entity types or properties the connectors do not know** fail the load, so the host does not start.
- `PolicyVersion` is `sha256:` plus the hash of the file; the decision cache uses it as part of its key.

## Evaluation

For a request (subject roles, action, attributes):

1. **Action**: at least one role of the subject must grant the action, otherwise `Deny(action_denied)`. Unknown roles
   are ignored.
2. **Attributes**: every attribute's required action must be granted by any role of the subject, otherwise
   `Deny(attribute_denied)` listing the denied attributes.
3. **Row constraints** come only from the roles that grant the action. Per entity type:
   - a single granting role with a predicate → that predicate;
   - several granting roles with predicates → `or` of them (union of the allowed rows);
   - any granting role **without** a predicate for that entity type → no restriction.

   A role that does not grant the action can neither add nor lift constraints.

## Demo rights matrix

| Role | Actions | Rows |
|---|---|---|
| `hr` | employees incl. internal and sensitive fields; articles | – |
| `hr_uk` | like `hr` | `Employees`: `Country eq 'UK'` |
| `sales` | customers incl. contact data; articles incl. stock and prices; order details | – |
| `viewer` | articles (basic fields) | `Products`: `Discontinued eq false` |

Demo users in Keycloak: alice → `hr`, bob → `sales`, carol → `viewer`, dave → `hr_uk`.

## Fault injection

For fail-closed demos and tests, `Gateway:Authorization:InMemory:Fault` can be `Throw`, `Indeterminate` or `Delay`
(with `FaultDelayMs`, to trip `Gateway:Authorization:TimeoutMs`). `Throw` and `Indeterminate` deny every call, `Delay`
does so once it exceeds the timeout. Never set it in production.
