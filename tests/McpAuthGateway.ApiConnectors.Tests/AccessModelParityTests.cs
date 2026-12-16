using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using McpAuthGateway.ApiConnectors.Northwind;
using Shouldly;
using Xunit;

namespace McpAuthGateway.ApiConnectors.Tests;

/// <summary>
/// The gateway and the sample Northwind service ask the same policy, but each classifies the fields itself. If the two
/// classifications drift apart, one of them asks the PDP for the wrong action.
/// </summary>
public sealed class AccessModelParityTests
{
    [Fact]
    public void SampleService_ClassifiesEntitySetsAndFieldsLikeTheGateway()
    {
        using var json = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "access-model.json")));
        var service = json.RootElement.EnumerateObject().SelectMany(set => set.Value.GetProperty("fields").EnumerateObject()
            .SelectMany(group => group.Value.EnumerateArray().Select(field => $"{set.Name}.{field.GetString()} {group.Name}"))
            .Append($"{set.Name} {set.Value.GetProperty("action").GetString()}"));

        var queries = new NorthwindTools().GetTools().Where(t => t.Name.EndsWith("_query", StringComparison.Ordinal)).ToList();
        var gateway = queries.SelectMany(tool =>
        {
            var policy = NorthwindModel.Slice.Policy(tool.Permission.ResourceType);
            return policy.Properties.Select(p => $"{policy.EntitySet}.{p.Key} {p.Value}")
                .Concat(policy.Navigations.Select(n => $"{policy.EntitySet}.{n.Name} {n.RequiredAction}"))
                .Append($"{policy.EntitySet} {tool.Permission.Action}");
        });

        service.Order(StringComparer.Ordinal).ShouldBe(gateway.Order(StringComparer.Ordinal));
    }
}
