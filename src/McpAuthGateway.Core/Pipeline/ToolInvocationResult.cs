using System.Collections.Generic;
using System.Text.Json;
using McpAuthGateway.Core.Authorization;

namespace McpAuthGateway.Core.Pipeline;

public sealed record ToolSucceeded(JsonElement Content);

/// <summary>Unknown tool. Must look the same to the outside as <see cref="ToolDenied"/>.</summary>
public sealed record ToolNotFound;

/// <param name="ReasonCode">Internal, for audit only.</param>
/// <param name="DeniedAttributes">Whether the names reach the client is decided by the host (<c>ExposeDeniedAttributes</c>).</param>
public sealed record ToolDenied(string ReasonCode, IReadOnlyList<AttributeRef> DeniedAttributes);

/// <param name="Message">Correctable hint for the model.</param>
public sealed record ToolValidationFailed(string Message);

public sealed record ToolUpstreamFailed(string Message);

public union ToolInvocationResult(ToolSucceeded, ToolNotFound, ToolDenied, ToolValidationFailed, ToolUpstreamFailed);
