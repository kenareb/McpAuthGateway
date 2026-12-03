using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Identity;

namespace McpAuthGateway.Core.Connectors;

/// <param name="NormalizedArguments">Arguments validated and normalized by the analyzer, never the raw arguments.</param>
/// <param name="OnBehalfOf">For audit and token exchange, not for passthrough.</param>
/// <param name="Constraints">From the PDP; must be enforced, otherwise the call has to fail.</param>
public sealed record ConnectorCall(
    string Operation,
    JsonElement NormalizedArguments,
    Subject OnBehalfOf,
    IReadOnlyList<RowConstraint> Constraints);

/// <param name="Content">Result passed to the MCP client.</param>
/// <param name="IsNotFound">
/// The addressed item does not exist within the permitted rows (e.g. key access filtered by a row constraint).
/// Reported to the client exactly like an unknown or denied tool.
/// </param>
public sealed record ConnectorResult(JsonElement Content, bool IsNotFound = false)
{
    public static ConnectorResult NotFound { get; } = new(default, IsNotFound: true);
}

/// <summary>Access to a downstream API. The connector obtains credentials itself via <see cref="IConnectorCredentialProvider"/>.</summary>
public interface IApiConnector
{
    string Name { get; }

    ValueTask<ConnectorResult> InvokeAsync(ConnectorCall request, CancellationToken ct);
}
