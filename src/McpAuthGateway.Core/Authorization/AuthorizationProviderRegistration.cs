using System;

namespace McpAuthGateway.Core.Authorization;

/// <summary>Registers a PDP implementation under the name used in <c>Gateway:Authorization:Provider</c>.</summary>
public sealed record AuthorizationProviderRegistration(string Name, Func<IServiceProvider, IAuthorizationDecisionPoint> Create);
