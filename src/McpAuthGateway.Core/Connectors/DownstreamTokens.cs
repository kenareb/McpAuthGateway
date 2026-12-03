using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace McpAuthGateway.Core.Connectors;

/// <summary>Token requested for a downstream API: fixed audience and minimal scopes per connector.</summary>
public sealed class DownstreamTokenOptions
{
    /// <summary>Audience (or resource) of the downstream API.</summary>
    public string Audience { get; set; } = string.Empty;

    public List<string> Scopes { get; set; } = [];

    /// <summary>Upper bound for caching a token; the token's own lifetime minus a safety margin always wins.</summary>
    public int CacheSeconds { get; set; } = 60;
}

/// <summary>Routes credential requests to the provider registered for their <see cref="DownstreamAuthMode"/>; unknown modes fail.</summary>
public sealed class CredentialProviderRouter : IConnectorCredentialProvider
{
    private readonly Dictionary<DownstreamAuthMode, IConnectorCredentialProvider> _providers;

    public CredentialProviderRouter(IReadOnlyDictionary<DownstreamAuthMode, IConnectorCredentialProvider> providers)
    {
        ArgumentNullException.ThrowIfNull(providers);
        _providers = providers.ToDictionary();
    }

    public ValueTask<ConnectorCredential> GetAsync(ConnectorCredentialRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Mode == DownstreamAuthMode.None)
        {
            return ValueTask.FromResult(ConnectorCredential.Anonymous);
        }

        return _providers.TryGetValue(request.Mode, out var provider)
            ? provider.GetAsync(request, ct)
            : throw new InvalidOperationException($"No credential provider for mode {request.Mode} (connector '{request.ConnectorName}').");
    }
}
