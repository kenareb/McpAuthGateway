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

public sealed record ConnectorResult(JsonElement Content);

/// <summary>Access to a downstream API. The connector obtains credentials itself via <see cref="IConnectorCredentialProvider"/>.</summary>
public interface IApiConnector
{
    string Name { get; }

    ValueTask<ConnectorResult> InvokeAsync(ConnectorCall request, CancellationToken ct);
}
