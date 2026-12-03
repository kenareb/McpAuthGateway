## What and why

## Checklist
- [ ] I have signed the [Contributor License Agreement](https://github.com/kenareb/McpAuthGateway/blob/main/CLA.md) (the CLA bot explains how)
- [ ] `dotnet build -warnaserror` and `dotnet test --solution McpAuthGateway.slnx` are green
- [ ] Failure paths fail closed (errors, timeouts and unknown input deny)
- [ ] No tokens, secrets or filter values in logs, audit events, results or test output
- [ ] Architecture rules still hold (`McpAuthGateway.Architecture.Tests`)
- [ ] Docs and ADRs updated where behavior or decisions changed
- [ ] Lock files updated if packages changed (`dotnet restore --force-evaluate`)
