using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using McpAuthGateway.Core.Analysis;

namespace McpAuthGateway.Core.Tools;

/// <summary>Coarse permission of a tool (action and resource type).</summary>
public sealed record PermissionRequirement(string Action, string ResourceType);

/// <summary>Declarative tool definition: permission, analyzer and connector operation in one place.</summary>
public sealed record ToolDescriptor(
    string Name,
    string Description,
    JsonElement InputSchema,
    PermissionRequirement Permission,
    IAccessFootprintAnalyzer Analyzer,
    string ConnectorName,
    string Operation);

public interface IToolCatalogContributor
{
    IEnumerable<ToolDescriptor> GetTools();
}

public interface IToolCatalog
{
    IReadOnlyList<ToolDescriptor> All { get; }

    bool TryGet(string name, [NotNullWhen(true)] out ToolDescriptor? tool);
}
