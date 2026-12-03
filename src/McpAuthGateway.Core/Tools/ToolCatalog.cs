using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;

namespace McpAuthGateway.Core.Tools;

public sealed class ToolCatalog : IToolCatalog
{
    private readonly Dictionary<string, ToolDescriptor> _byName;

    public ToolCatalog(IEnumerable<IToolCatalogContributor> contributors)
    {
        ArgumentNullException.ThrowIfNull(contributors);

        All = contributors.SelectMany(c => c.GetTools()).ToList();

        var duplicates = All.GroupBy(t => t.Name, StringComparer.Ordinal).Where(g => g.Count() > 1).Select(g => g.Key).ToList();
        if (duplicates.Count > 0)
        {
            throw new InvalidOperationException($"Duplicate tool names in catalog:{string.Join(", ", duplicates)}");
        }

        _byName = All.ToDictionary(t => t.Name, StringComparer.Ordinal);
    }

    public IReadOnlyList<ToolDescriptor> All { get; }

    public bool TryGet(string name, [NotNullWhen(true)] out ToolDescriptor? tool) => _byName.TryGetValue(name, out tool);
}
