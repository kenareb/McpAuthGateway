using System.Collections.Generic;

namespace McpAuthGateway.Core.Identity;

/// <summary>Caller of a tool, derived from a validated token.</summary>
/// <param name="Issuer">Token issuer (<c>iss</c>); makes <paramref name="SubjectId"/> unique across identity providers.</param>
/// <param name="SubjectId">User identifier (<c>sub</c>).</param>
/// <param name="TenantId">Optional tenant.</param>
/// <param name="ClientId">Acting MCP client (<c>azp</c>/<c>client_id</c>).</param>
/// <param name="Scopes">Granted scopes.</param>
/// <param name="Roles">Roles as input for the PDP, not as a decision.</param>
public sealed record Subject(
    string Issuer,
    string SubjectId,
    string? TenantId,
    string ClientId,
    IReadOnlySet<string> Scopes,
    IReadOnlySet<string> Roles);
