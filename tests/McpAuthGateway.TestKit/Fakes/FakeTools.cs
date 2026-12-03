using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Analysis;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Connectors;
using McpAuthGateway.Core.Tools;

namespace McpAuthGateway.TestKit.Fakes;

/// <summary>Analyzer that accepts every argument and reports a fixed footprint.</summary>
public sealed class AcceptAllAnalyzer(AccessFootprint footprint) : IAccessFootprintAnalyzer
{
    public ValueTask<AnalysisResult> AnalyzeAsync(ToolDescriptor tool, JsonElement arguments, CancellationToken ct) =>
        ValueTask.FromResult<AnalysisResult>(new AnalysisOk(footprint, arguments));
}

/// <summary>Connector that echoes the call back as JSON.</summary>
public sealed class EchoConnector(string name = "echo") : IApiConnector
{
    public string Name { get; } = name;

    public List<ConnectorCall> Calls { get; } = [];

    public ValueTask<ConnectorResult> InvokeAsync(ConnectorCall request, CancellationToken ct)
    {
        Calls.Add(request);
        return ValueTask.FromResult(new ConnectorResult(JsonSerializer.SerializeToElement(new
        {
            operation = request.Operation,
            arguments = request.NormalizedArguments,
            constraints = request.Constraints.Count,
        })));
    }
}

public sealed class StaticToolContributor(params ToolDescriptor[] tools) : IToolCatalogContributor
{
    public IEnumerable<ToolDescriptor> GetTools() => tools;

    /// <summary>A tool <c>name</c> with action <c>action</c> on resource <c>Products</c>, served by <see cref="EchoConnector"/>.</summary>
    public static ToolDescriptor EchoTool(string name, string action, params AttributeRef[] attributes) => new(
        name,
        $"Test tool {name}",
        JsonElement.Parse("""{"type":"object","properties":{"q":{"type":"string"}}}"""),
        new PermissionRequirement(action, "Products"),
        new AcceptAllAnalyzer(new AccessFootprint(new ResourceRef("Products", null, null), attributes)),
        "echo",
        "Echo");
}
