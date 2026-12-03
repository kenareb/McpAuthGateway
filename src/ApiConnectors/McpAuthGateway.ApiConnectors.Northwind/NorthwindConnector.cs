using System;
using System.Net.Http;
using McpAuthGateway.ApiConnectors.OData;
using McpAuthGateway.Core.Connectors;
using Microsoft.Extensions.Logging;

namespace McpAuthGateway.ApiConnectors.Northwind;

/// <summary>Configuration section <c>Gateway:Connectors:Northwind</c>.</summary>
public sealed class NorthwindOptions
{
    public const string Section = "Gateway:Connectors:Northwind";

    /// <summary>Service root, must end with <c>/</c>.</summary>
    public string BaseUrl { get; set; } = "https://services.odata.org/V4/Northwind/Northwind.svc/";

    /// <summary>The public demo service needs no credentials.</summary>
    public DownstreamAuthMode Credential { get; set; } = DownstreamAuthMode.None;

    /// <summary>Audience and scopes of the downstream token; required unless <see cref="Credential"/> is <c>None</c>.</summary>
    public DownstreamTokenOptions DownstreamToken { get; set; } = new();

    public int TimeoutSeconds { get; set; } = 10;
}

public static class NorthwindConnector
{
    /// <param name="httpClient">Client with <c>BaseAddress</c> = <see cref="NorthwindOptions.BaseUrl"/>.</param>
    public static ODataConnector Create(Func<HttpClient> httpClient, ODataConnectorAuth auth, ILogger logger) =>
        new(NorthwindModel.ConnectorName, NorthwindModel.Slice, NorthwindModel.Operations, httpClient, auth, logger);
}
