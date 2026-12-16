# ADR-014: Protected Northwind sample and a second gateway instance

- Status: Accepted
- Date: 2026-12-16

## Context

ADR-012 names query rewriting plus token exchange as the target picture: two independent enforcement points. The public
Northwind service cannot show it, because it accepts no tokens and knows no rights. The TestKit's fake service runs
only inside tests and uses the gateway's own model and parser.

## Decision

1. **A separate sample service** (`samples/McpAuthGateway.Samples.NorthwindApi`) with the same four entity sets. It
   references no gateway project and uses Microsoft's OData server library (OData 8; the gateway uses OData 9).
2. **The service enforces, the PDP decides.** It validates the exchanged token (issuer, signature, `aud`, scope,
   `azp`), finds the fields of the query itself, asks the same OPA policy as the gateway, and applies the row
   constraints to its own rows. No decision means no data.
3. **A second gateway instance** (`gateway-protected`, Compose profile `protected`) in front of it. The public instance
   stays as it is and never exchanges tokens, so no user token can reach the public service.
4. **One audience per instance.** Each instance has its own canonical URI, Keycloak client and MCP client. The audience
   mapper sits on the MCP client, not on the shared scope `mcp:tools`; otherwise every token would carry both audiences.

## Alternatives

| Option | Result |
|---|---|
| Own rules in the service instead of the shared policy | would also catch a wrong policy, but every right is maintained twice; rejected for the demo |
| One gateway with two Northwind connectors | same tool names twice, one canonical URI for two trust levels; rejected |
| One shared audience | a token for one instance would work at the other; rejected |
| One MCP client, audience chosen by scope | needs a configurable scope and clients that request it; possible later |

## Consequences

- A bug in the gateway, or a call that bypasses it, does not expose data. **A mistake in the shared policy is not
  caught**: both ask the same PDP.
- The field classification exists twice (`NorthwindModel.cs`, `access-model.json`); a test compares them.
- The service sees constraint fields that the gateway adds to `$select` as ordinary access. A role must therefore be
  allowed to read the fields of its own row constraints.
- The service offers collections only, so it checks the list action even for `*_get` tools, which the gateway sends as
  filtered collection queries. A role with a `*_get` tool needs the list action as well.
- The sample needs OPA (or a PDP reachable over the network); the InMemory PDP lives inside the gateway process.
