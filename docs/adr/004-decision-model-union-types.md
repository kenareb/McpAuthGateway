# ADR-004: Decision model as C# 15 union types

- Status: Accepted (verified in Spike 0)
- Date: 2026-12-02

## Context

A PDP answer is exactly one of `Permit` (with mandatory row constraints), `Deny` (with reason code and denied
attributes) or `Indeterminate`. Treating a forgotten case as "allowed" would be a security bug. The same holds for
analysis results (`Ok` or `Invalid`) and row predicates (comparison, and, or, not).

## Decision

- Use C# 15 union types: `public union AuthorizationDecision(Permit, Deny, Indeterminate);`, likewise
  `AnalysisResult` and `RowPredicate`.
- Switches over these unions are exhaustive. A missing case is compiler warning CS8509, which `TreatWarningsAsErrors`
  turns into a build error.
- Fallback, had unions not been stable in SDK 11.0.100: `abstract record` with `sealed` derivations plus an
  architecture test. Not needed.

## Consequences

- New cases are found by the compiler wherever a decision is evaluated.
- Unions are structs: a nullable union is `Nullable<T>`, and casts must be replaced by patterns
  (`decision is Deny deny`). This is noted in the contributor docs.
