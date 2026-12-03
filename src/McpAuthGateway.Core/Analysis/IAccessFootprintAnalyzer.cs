using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Tools;

namespace McpAuthGateway.Core.Analysis;

/// <summary>What a tool call would touch: the resource and every affected attribute.</summary>
public sealed record AccessFootprint(ResourceRef Resource, IReadOnlyList<AttributeRef> Attributes);

public sealed record AnalysisOk(AccessFootprint Footprint, JsonElement NormalizedArguments);

/// <param name="Message">Correctable hint for the model, without internal details.</param>
public sealed record AnalysisInvalid(string Message);

public union AnalysisResult(AnalysisOk, AnalysisInvalid);

public interface IAccessFootprintAnalyzer
{
    /// <summary>Side-effect free: parses, validates and normalizes the arguments and determines the access footprint.</summary>
    ValueTask<AnalysisResult> AnalyzeAsync(ToolDescriptor tool, JsonElement arguments, CancellationToken ct);
}
