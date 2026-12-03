using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Connectors;
using McpAuthGateway.Core.Diagnostics;
using Microsoft.Extensions.Logging;

namespace McpAuthGateway.ApiConnectors.OData;

/// <summary>How a connector authenticates against its downstream service.</summary>
/// <param name="Credentials">Required unless <paramref name="Mode"/> is <see cref="DownstreamAuthMode.None"/>.</param>
public sealed record ODataConnectorAuth(DownstreamAuthMode Mode, IConnectorCredentialProvider? Credentials = null)
{
    public static ODataConnectorAuth Anonymous { get; } = new(DownstreamAuthMode.None);
}

/// <summary>
/// Generic read-only OData connector: re-parses the normalized arguments, applies the PDP's row constraints on the AST,
/// calls the service and runs the response guard. Credentials are obtained here, never passed through from the caller.
/// </summary>
public sealed partial class ODataConnector : IApiConnector
{
    private readonly ODataSlice _slice;
    private readonly IReadOnlyDictionary<string, ODataToolBinding> _operations;
    private readonly Func<HttpClient> _httpClient;
    private readonly ODataConnectorAuth _auth;
    private readonly ILogger _logger;

    /// <param name="httpClient">Returns a client whose <see cref="HttpClient.BaseAddress"/> is the service root (ending with <c>/</c>).</param>
    public ODataConnector(string name, ODataSlice slice, IReadOnlyDictionary<string, ODataToolBinding> operations, Func<HttpClient> httpClient, ODataConnectorAuth auth, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(auth);
        if (auth.Mode != DownstreamAuthMode.None && auth.Credentials is null)
        {
            throw new ArgumentException($"Connector '{name}' uses {auth.Mode} but has no credential provider.", nameof(auth));
        }

        Name = name;
        _slice = slice;
        _operations = operations;
        _httpClient = httpClient;
        _auth = auth;
        _logger = logger;
    }

    public string Name { get; }

    public async ValueTask<ConnectorResult> InvokeAsync(ConnectorCall request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!_operations.TryGetValue(request.Operation, out var binding))
        {
            throw new InvalidOperationException($"Connector '{Name}' has no operation '{request.Operation}'.");
        }

        try
        {
            var query = ODataQuery.Parse(_slice, binding, request.NormalizedArguments);
            var relativeUri = query.BuildRelativeUri(request.Constraints);
            var http = _httpClient();
            var serviceRoot = http.BaseAddress ?? throw new InvalidOperationException($"Connector '{Name}' has no base address.");

            using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(relativeUri, UriKind.Relative));
            message.Headers.Accept.ParseAdd("application/json;odata.metadata=minimal");
            message.Headers.Add("OData-MaxVersion", "4.0");
            await AuthenticateAsync(message, request, ct).ConfigureAwait(false);

            using var response = await http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                throw new HttpRequestException($"Downstream service answered {(int)response.StatusCode}.", null, response.StatusCode);
            }

            using var document = await ReadJsonAsync(response, ct).ConfigureAwait(false);
            return ODataResponseGuard.Apply(query, request.Constraints, document.RootElement, serviceRoot);
        }
        catch (ODataEnforcementException ex)
        {
            GatewayTelemetry.EnforcementFailures.Add(1, new KeyValuePair<string, object?>("connector", Name));
            Log.EnforcementFailed(_logger, ex, Name, request.Operation);
            throw;
        }
    }

    private async ValueTask AuthenticateAsync(HttpRequestMessage message, ConnectorCall request, CancellationToken ct)
    {
        if (_auth.Mode == DownstreamAuthMode.None)
        {
            return;
        }

        var credential = await _auth.Credentials!.GetAsync(new ConnectorCredentialRequest(Name, request.OnBehalfOf, _auth.Mode), ct).ConfigureAwait(false);
        var token = credential.AccessToken ?? throw new InvalidOperationException($"No credential for connector '{Name}'.");
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Reveal());
    }

    private async Task<JsonDocument> ReadJsonAsync(HttpResponseMessage response, CancellationToken ct)
    {
        var limit = _slice.Limits.MaxResponseBytes;
        if (response.Content.Headers.ContentLength > limit)
        {
            throw new ODataEnforcementException($"Downstream response exceeds {limit} bytes.");
        }

        var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            using var buffer = new MemoryStream();
            var chunk = new byte[81920];
            int read;
            while ((read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + read > limit)
                {
                    throw new ODataEnforcementException($"Downstream response exceeds {limit} bytes.");
                }

                buffer.Write(chunk, 0, read);
            }

            try
            {
                return JsonDocument.Parse(buffer.ToArray());
            }
            catch (JsonException ex)
            {
                throw new ODataEnforcementException("Downstream response is not valid JSON.", ex);
            }
        }
    }

    private static partial class Log
    {
        [LoggerMessage(300, LogLevel.Error, "Enforcement failure in connector {Connector}, operation {Operation}; call rejected.")]
        public static partial void EnforcementFailed(ILogger logger, Exception ex, string connector, string operation);
    }
}
