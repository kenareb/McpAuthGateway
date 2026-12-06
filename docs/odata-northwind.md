# OData downstream: the Northwind slice

OData is a query language over HTTP. A single request can touch many fields and related entities through
`$select`, `$filter`, `$orderby` and `$expand`, which makes it a good showcase for authorization on entity,
field and navigation level. The gateway exposes a slice of the public Northwind OData v4 service
(`https://services.odata.org/V4/Northwind/Northwind.svc/`) as typed MCP tools.

## Tools

| Tool | OData request | Coarse action | Notes |
|---|---|---|---|
| `employees_query` | `GET Employees` | `employee:list` | `filter`, `select`, `orderby`, `top`, `skip`, `count`, `cursor` |
| `employee_get` | `GET Employees(id)` | `employee:read` | integer key |
| `customers_query` | `GET Customers` | `customer:list` | as above |
| `customer_get` | `GET Customers('id')` | `customer:read` | string key, format `^[A-Z]{5}$` checked first |
| `articles_query` | `GET Products` | `article:list` | `expand` only `Order_Details` |
| `article_get` | `GET Products(id)` | `article:read` | |
| `prices_query` | `GET Order_Details` | `price:list` | |

Parameters are the system query options without `$` (`filter` → `$filter`), because some clients handle special
characters in parameter names poorly. `top` defaults to 20 (max 50). Without `select`, a **default select** of
uncritical fields is used, never "all properties". Paging uses an opaque `cursor`, never raw URLs.

Results have the shape `{ "items": [...], "count": n, "cursor": "..." }` (`count` only with `count=true`,
`cursor` only if there is a next page). Key access returns the item itself.

## Query guard (`ApiConnectors.OData`)

1. **Parse** each option with `ODataQueryOptionParser` against the embedded EDM snapshot
   ([`Northwind.csdl.xml`](../src/ApiConnectors/McpAuthGateway.ApiConnectors.Northwind/Northwind.csdl.xml)),
   case-sensitive. Parser errors become a validation error for the model.
2. **Validate** against the allowlist: only slice entity sets and classified properties; no `$apply`, `$search`,
   `$compute`, `$batch`, `$ref`, arbitrary paths, lambda operators, navigation paths in filters or parameter aliases;
   filter operators limited to `eq`, `ne`, `gt`, `ge`, `lt`, `le`, `and`, `or`, `not` and `in` (no arithmetic,
   negation or `has`); functions limited to `contains`, `startswith`, `endswith`, `tolower`, `toupper`, `length`, `trim`, `year`, `month`,
   `day`; `select=*` is rejected; inside `expand` only `$select`; limits for `top`, `skip`, filter nodes, orderby
   fields, expand depth and argument length.
3. **Footprint**: every property from `select`, `filter`, `orderby` and `expand` becomes an `AttributeRef`
   with its usage and required action. Filtered and sorted fields count as access, otherwise restricted fields
   could be guessed through filter oracles (`UnitPrice gt 50`). Every list also reads the key fields (usage `Paged`):
   they order the result and break ties of a user `orderby`, and the service writes their values into the skip token
   that reaches the caller in the cursor. Listing an entity set therefore needs read access to its key.
4. **Rebuild** the query from the validated syntax tree (`ODataUri.BuildUri`); the raw strings of the model never
   reach the service. The normalized arguments are what the connector receives.

## Attribute classification

| Entity set | Properties | Required action |
|---|---|---|
| Employees | `EmployeeID`, `FirstName`, `LastName`, `Title` | `employee:read` |
| Employees | `City`, `Country`, `Extension`, `ReportsTo` | `employee:read_internal` |
| Employees | `BirthDate`, `HireDate`, `HomePhone`, `Address`, `PostalCode`, `Notes` | `employee:read_sensitive` |
| Customers | `CustomerID`, `CompanyName`, `ContactTitle`, `Country` | `customer:read` |
| Customers | `City`, `Region` | `customer:read_internal` |
| Customers | `ContactName`, `Address`, `PostalCode`, `Phone`, `Fax` | `customer:read_contact` |
| Products | `ProductID`, `ProductName`, `QuantityPerUnit`, `Discontinued` | `article:read` |
| Products | `UnitsInStock`, `UnitsOnOrder`, `ReorderLevel` | `article:read_stock` |
| Products | `UnitPrice` | `price:read` |
| Order_Details | `OrderID`, `ProductID` | `price:list` |
| Order_Details | `UnitPrice`, `Quantity`, `Discount` | `price:read` |

Expanding `Products → Order_Details` requires `price:list` for the navigation plus the actions of the expanded
fields (by default all of them, hence `price:read`), so `$expand` cannot escalate rights.

## Enforcement towards the service (ADR-012)

The service does not know who is asking; it receives a query that the gateway has already restricted.

- **Query rewriting** (always on): the PDP returns neutral row constraints. The connector translates them into an
  OData filter AST (properties must exist in the model, values are converted to the EDM type and serialized as
  literals) and combines them as `(user filter) and (constraint)`, so an `or` in the user filter cannot escape.
  Key access becomes a collection query (`Products?$filter=ProductID eq 5 and Discontinued eq false`); zero rows
  are reported exactly like an unknown tool. Constraints of expanded entity sets become a nested `$filter`.
  A constraint on an unknown entity set or property, or with a value of the wrong type, fails closed.
- **Response guard** (safety net): projects every row onto the requested fields, drops OData annotations and
  unexpected fields, checks every returned row against the row constraints (violation or missing constraint field ⇒
  the call fails and the `mcpgw.enforcement.failures` counter increments; the query always requests the constraint
  fields and the guard projects them away), limits the response size and accepts `@odata.nextLink` only
  inside the configured service root; the cursor carries only the paging state of the next link (`$skiptoken`,
  `$top`, `$skip`; bounded by `MaxTop`/`MaxSkip` like the arguments), and the query including its constraints is
  rebuilt for every page. The downstream `$orderby` gets the missing key fields appended, so paging stays complete
  when the sort field is not unique.
- **Token exchange** (optional, `Credential=TokenExchange`): additive second enforcement in the service itself, see
  [token-exchange.md](token-exchange.md).

## Configuration

```jsonc
"Gateway": {
  "Connectors": {
    "Northwind": {
      "BaseUrl": "https://services.odata.org/V4/Northwind/Northwind.svc/",
      "Credential": "None",          // None | ClientCredentials | TokenExchange
      "DownstreamToken": { "Audience": "...", "Scopes": [], "CacheSeconds": 60 },   // unless Credential is None
      "TimeoutSeconds": 10
    }
  }
}
```

## Testing

- `tests/McpAuthGateway.ApiConnectors.Tests`: guard, rewrite and response guard tests against the snapshot, and
  connector tests over HTTP against the TestKit's `FakeODataServer`.
- `FakeODataServer` (TestKit) is an in-process stand-in for the service built on `Microsoft.OData.Core` 9: it
  evaluates `$filter`, `$select`, `$expand`, `$orderby`, `$top`, `$skip`, `$count`, pages with `$skiptoken`, and can
  misbehave on purpose (ignore `$select`/`$filter`, foreign next links, 401) to exercise the response guard.
  (`Microsoft.AspNetCore.OData` has no stable release for OData 9 yet.)
- A single smoke test runs against the public service: `MCPGW_NORTHWIND_EXTERNAL=1` and
  `dotnet test --project tests/McpAuthGateway.ApiConnectors.Tests -- --filter-trait "Category=External"`.

## Connecting another OData service

1. Download its `$metadata`, trim it to the entity sets you expose and embed it as a resource.
2. Classify every exposed property with a required action and pick a default select per entity set
   (`ODataEntitySetPolicy`); list allowed navigations with their action.
3. Create the slice with `ODataSlice.FromCsdl(...)` (validated against the model at startup), define the operations
   (`ODataToolBinding`), write the tool descriptors with `ODataQueryGuard` as analyzer, and create an
   `ODataConnector`.
4. Register the connector, the tool contributor and a named `HttpClient` in the host. The guard and the
   enforcement in `ApiConnectors.OData` stay unchanged.
