# Authorization and the PDP adapters

The gateway decides nothing itself. Every check goes to an `IAuthorizationDecisionPoint` (PDP) through the port in
`McpAuthGateway.Core`; the provider is chosen with `Gateway:Authorization:Provider`. Answers are `Permit` (with
mandatory row constraints), `Deny` (with the denied attributes) or `Indeterminate`, which is treated like `Deny`.
Timeouts and exceptions are `Indeterminate` as well (fail closed).

Every PDP is wrapped, from the inside out, in a timeout (`Gateway:Authorization:TimeoutMs`), a circuit breaker and
the decision cache. After `CircuitBreakerFailures` consecutive failures (default 5; 0 disables the breaker) the breaker
opens for `CircuitBreakerSeconds` (default 30): checks fail fast as `Indeterminate` without reaching the PDP, then a
single trial call decides whether it closes again. Calls cancelled by the client do not count as failures.

Providers:

| Provider | Project | Model | Use |
|---|---|---|---|
| `InMemory` (default) | `AuthAdapters.InMemory` | roles → actions and row predicates in a JSON file | demos, tests, reference semantics |
| `Opa` | `AuthAdapters.Opa` | Open Policy Agent, policy in Rego | [Open Policy Agent](#open-policy-agent-opa) |
| `OpenFga` | `AuthAdapters.OpenFga` | OpenFGA, relationship-based | [OpenFGA](#openfga) |
| – | `AuthAdapters.Template` | commented template, shared wire format and transport | starting point for other systems |

All three providers implement the same demo rights matrix with the same semantics; a parity test compares every
decision ([ADR-013](adr/013-opa-and-openfga-adapters.md)).

`AuthAdapters.InMemory` is the reference PDP: small, deterministic, driven by a JSON policy file. It is meant for
demos, tests and as an example.

## InMemory policy file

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

## InMemory evaluation

For a request (subject roles, action, attributes):

1. **Action**: at least one role of the subject must grant the action, otherwise `Deny(action_denied)`. Unknown roles
   are ignored.
2. **Attributes**: every attribute's required action must be granted by any role of the subject, otherwise
   `Deny(attribute_denied)` listing the denied attributes. This includes the key fields every list reads for sorting
   and paging (usage `Paged`): **a role that grants a list action must also grant the action of the key fields**
   (Northwind: `employee:list` needs `employee:read` for `EmployeeID`, `customer:list` needs `customer:read`,
   `article:list` needs `article:read`; `price:list` covers the `Order_Details` keys itself). The demo roles do.
   A role must also be allowed to read the fields of its own row constraints: a downstream API that asks the PDP itself
   sees them in the query of the gateway ([ADR-014](adr/014-protected-northwind-sample.md)).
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
| `sales` | customers incl. contact data; articles incl. stock and prices; order line prices (`prices_query` and `$expand=Order_Details`, both through `price:list`/`price:read`; there is no separate `order:*` action) | – |
| `viewer` | articles (basic fields) | `Products`: `Discontinued eq false` |

Demo users in Keycloak: alice → `hr`, bob → `sales`, carol → `viewer`, dave → `hr_uk`.

## Fault injection

For fail-closed demos and tests, `Gateway:Authorization:InMemory:Fault` can be `Throw`, `Indeterminate` or `Delay`
(with `FaultDelayMs`, to trip `Gateway:Authorization:TimeoutMs`). `Throw` and `Indeterminate` deny every call, `Delay`
does so once it exceeds the timeout. Never set it in production.

## Open Policy Agent (OPA)

`AuthAdapters.Opa` sends the gateway's neutral request ([`PdpWireFormat`](../src/AuthAdapters/McpAuthGateway.AuthAdapters.Template/PdpWireFormat.cs))
as OPA's `input` to the Data API and expects the answer in the same format. All semantics live in Rego; the demo
policy is [policies/opa/mcpgw.rego](../src/McpAuthGateway.Host/policies/opa/mcpgw.rego), its unit tests are in
`mcpgw_test.rego`.

| Rule | Request | Answer |
|---|---|---|
| `mcpgw/decision` | `POST /v1/data/mcpgw/decision`, `{"input": <request>}` | `{"result": <decision>}` |
| `mcpgw/decisions` | `POST /v1/data/mcpgw/decisions`, `{"input": {"requests": [...]}}` | `{"result": [<decision>, ...]}`, one per request |
| `mcpgw/policy_version` | `GET /v1/data/mcpgw/policy_version` | `{"result": "demo-2026-12-03.1"}` |

```json
{ "decision": "permit", "policyVersion": "demo-2026-12-03.1",
  "constraints": [ { "entity": "Products", "predicate": { "property": "Discontinued", "eq": false } } ] }
{ "decision": "deny", "reason": "attribute_denied", "deniedAttributes": [ { "entity": "Products", "property": "UnitPrice" } ] }
```

Configuration (`Gateway:Authorization:Opa`):

| Setting | Default | Meaning |
|---|---|---|
| `BaseUrl` | `http://localhost:8181/` | OPA server |
| `DecisionPath`, `BatchPath`, `PolicyVersionPath` | `mcpgw/decision`, `mcpgw/decisions`, `mcpgw/policy_version` | rule paths; an empty `BatchPath` sends batches one by one, an empty `PolicyVersionPath` uses the `policyVersion` of the last decision |
| `PolicyVersionRefreshSeconds` | 5 | how long a queried version is reused |
| `Retries` | 1 | additional attempts after network errors, 5xx and 429 |
| `ApiToken` | – | bearer token for OPA's token authentication; user secrets or environment only |

Fail closed: an undefined result (wrong path, policy not loaded), a malformed decision or constraint, a batch answer of
the wrong length and every transport error are `Indeterminate`. If the version rule cannot be read, the decision cache
is bypassed and `/readyz` reports the PDP as not ready.

Bump `policy_version` with every policy change, or derive it from the bundle revision when the policy is distributed
as an OPA bundle; the decision cache is keyed by it.

```powershell
docker run --rm -v ${PWD}/src/McpAuthGateway.Host/policies/opa:/p:ro openpolicyagent/opa:1.23.2 test /p -v
```

## OpenFGA

OpenFGA stores relationships, not policies. The demo model is
[policies/openfga/model.fga](../src/McpAuthGateway.Host/policies/openfga/model.fga), the store with tuples and tests
[store.fga.yaml](../src/McpAuthGateway.Host/policies/openfga/store.fga.yaml):

```text
type role        relations: assignee   [user]
type action      relations: granted    [role#assignee]   role:viewer#assignee granted    action:article.list
type row_filter  relations: applies_to [role#assignee]   role:viewer#assignee applies_to row_filter:products_active
```

Evaluation by `AuthAdapters.OpenFga`, with the same semantics as the reference PDP:

1. The roles of the token are checked as usersets, all pairs of (role, action) of a request or a whole `tools/list`
   batch in `batch-check` calls (at most `MaxChecksPerBatch` per call). Only role and action names reach OpenFGA,
   never user ids or tokens.
2. The action needs a granting role, every attribute's action any role of the subject (`Deny` as above).
3. For each granting role, `list-objects` returns the `row_filter` objects that apply to it. The
   [row filter file](../src/McpAuthGateway.Host/policies/openfga/row-filters.json) maps each id to an entity type and a
   predicate (the format of the InMemory policy). Several filters of one role on the same entity type are combined with
   `and`, filters of several roles with `or`; a granting role without a filter for an entity type lifts the
   restriction.

OpenFGA object ids must not contain `:`; actions are stored with `.` (`article:list` → `action:article.list`). Role or
action names that cannot be stored (containing `.`, `#`, `@`, `*`, `/` or whitespace) grant nothing.

Configuration (`Gateway:Authorization:OpenFga`):

| Setting | Default | Meaning |
|---|---|---|
| `ApiUrl` | `http://localhost:8081/` | OpenFGA HTTP API |
| `StoreId` or `StoreName` | `StoreName=mcp-auth-gateway` | a name must match exactly one store, otherwise every decision is `Indeterminate` |
| `AuthorizationModelId` | latest model | pin it in production |
| `RefreshSeconds` | 5 | how long resolved store and model ids are reused |
| `RowFiltersFile` | `policies/openfga/row-filters.json` | predicates of the row filters; validated against the connectors at startup |
| `Consistency` | server default | `MINIMIZE_LATENCY` or `HIGHER_CONSISTENCY` |
| `MaxChecksPerBatch` | 50 | must not exceed the server's limit |
| `Retries` | 1 | additional attempts after network errors, 5xx and 429 |
| `ApiToken` | – | pre-shared key; user secrets or environment only |

Fail closed: failed checks, unknown filter ids, missing or ambiguous stores, a store without a model and transport
errors make the affected decisions `Indeterminate`. The policy version is `openfga:<store>/<model>`; tuple changes do
not change it and take effect once cached decisions expire (`DecisionCacheSeconds`).

```powershell
docker run --rm -v ${PWD}/src/McpAuthGateway.Host/policies/openfga:/w:ro -w /w openfga/cli:v0.9.0 model test --tests store.fga.yaml
```

## Running OPA or OpenFGA locally

```powershell
# in docker/.env: MCPGW_PDP=Opa (or OpenFga)
docker compose -f docker/docker-compose.yml --profile opa up -d --build       # or --profile openfga
```

The `openfga-init` service imports the demo store once (OpenFGA runs with its in-memory datastore). From source, start
only the engines and select the provider:

```powershell
docker compose -f docker/docker-compose.yml --profile opa --profile openfga up -d opa openfga openfga-init
$env:Gateway__Authorization__Provider = 'Opa'   # or 'OpenFga'
dotnet run --project src/McpAuthGateway.Host
```

The adapter tests against the real engines carry `Category=External` and run when `MCPGW_OPA_URL`
(`http://localhost:8181/`) and `MCPGW_OPENFGA_URL` (`http://localhost:8081/`) are set; CI runs them in the
`pdp-engines` job.

## Writing another adapter

Start from `AuthAdapters.Template`: `PdpWireFormat` maps requests and decisions, `PdpHttpTransport` handles retries and
failure codes. Derive a test class from `DecisionPointContract`, register the adapter with an
`AuthorizationProviderRegistration` in the host, and, if the system can express the demo matrix, add it to the parity
test.
