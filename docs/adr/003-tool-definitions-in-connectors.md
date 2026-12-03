# ADR-003: Tool definitions live in the connector assemblies

- Status: Accepted
- Date: 2026-12-02

## Context

A tool binds a name, description and input schema to an action, a resource type, an analyzer for its arguments and
a connector operation. Splitting these across projects makes it easy to add a tool without its authorization
metadata.

## Decision

- A `ToolDescriptor` declares all of it in one place. Each connector contributes its tools through
  `IToolCatalogContributor` (the Northwind connector: `NorthwindTools`).
- The host collects all contributors via dependency injection into the `ToolCatalog`; duplicate names fail at startup.
- The connector, not the host, knows the attribute classification (which property requires which action).

## Consequences

- Adding a tool means changing one connector; the core and the host stay untouched.
- The catalog is static per process, while visibility is decided per caller by the PDP.
