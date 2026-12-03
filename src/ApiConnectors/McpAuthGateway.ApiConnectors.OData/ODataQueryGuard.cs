using System.Collections.Generic;
using System.Diagnostics;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Analysis;
using McpAuthGateway.Core.Diagnostics;
using McpAuthGateway.Core.Tools;

namespace McpAuthGateway.ApiConnectors.OData;

/// <summary>
/// Analyzer of OData tools: parse against the EDM snapshot, validate against the allowlist and limits, record the
/// access footprint (selected, filtered, sorted and expanded fields) and hand over arguments rebuilt from the AST.
/// </summary>
public sealed class ODataQueryGuard(ODataSlice slice, ODataToolBinding binding) : IAccessFootprintAnalyzer
{
    public ODataToolBinding Binding { get; } = binding;

    public ValueTask<AnalysisResult> AnalyzeAsync(ToolDescriptor tool, JsonElement arguments, CancellationToken ct)
    {
        using var activity = GatewayTelemetry.ActivitySource.StartActivity("odata.guard");
        try
        {
            var query = ODataQuery.Parse(slice, Binding, arguments);
            return ValueTask.FromResult<AnalysisResult>(new AnalysisOk(query.Footprint, query.ToNormalizedArguments()));
        }
        catch (ODataQueryException ex)
        {
            activity?.SetStatus(ActivityStatusCode.Error, "rejected");
            GatewayTelemetry.GuardRejections.Add(1, new KeyValuePair<string, object?>("entity_set", Binding.EntitySet));
            return ValueTask.FromResult<AnalysisResult>(new AnalysisInvalid(ex.Message));
        }
    }
}
