## What and why

## Checklist
- [ ] `dotnet build -warnaserror` and `dotnet test --solution McpAuthGateway.slnx` are green
- [ ] Failure paths fail closed (errors, timeouts and unknown input deny)
- [ ] No tokens, secrets or filter values in logs, audit events, results or test output
- [ ] Architecture rules still hold (`McpAuthGateway.Architecture.Tests`)
- [ ] Docs and ADRs updated where behavior or decisions changed
- [ ] Lock files updated if packages changed (`dotnet restore --force-evaluate`)
