using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using McpAuthGateway.AuthAdapters.InMemory;
using McpAuthGateway.Host.Mcp;
using McpAuthGateway.TestKit;
using ModelContextProtocol.Protocol;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Host.IntegrationTests;

/// <summary>The InMemory PDP inside the host: policy validation at startup and fail closed under injected faults.</summary>
public sealed class InMemoryPdpHostTests : IAsyncDisposable
{
    private readonly GatewayFactory _factory = new();
    private string? _policyFile;

    public InMemoryPdpHostTests()
    {
        _factory.Settings["Gateway:Authorization:Provider"] = InMemoryDecisionPoint.ProviderName;
    }

    [Fact]
    public void Policy_with_an_unknown_constraint_property_stops_the_host()
    {
        _policyFile = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(_policyFile, """{ "roles": { "viewer": { "actions": ["article:list"], "rows": { "Products": { "property": "Secret", "eq": 1 } } } } }""");
        _factory.Settings["Gateway:Authorization:InMemory:PolicyFile"] = _policyFile;

        var ex = Should.Throw<InvalidPolicyException>(() => _factory.CreateClient());

        ex.Message.ShouldContain("'Products.Secret'");
    }

    [Fact]
    public void Missing_policy_file_stops_the_host()
    {
        _factory.Settings["Gateway:Authorization:InMemory:PolicyFile"] = "policies/does-not-exist.json";

        Should.Throw<InvalidPolicyException>(() => _factory.CreateClient());
    }

    [Theory]
    [InlineData(InMemoryFault.Throw)]
    [InlineData(InMemoryFault.Indeterminate)]
    [InlineData(InMemoryFault.Delay)]
    public async Task Injected_faults_fail_closed(InMemoryFault fault)
    {
        _factory.Settings["Gateway:Authorization:InMemory:Fault"] = fault.ToString();
        _factory.Settings["Gateway:Authorization:InMemory:FaultDelayMs"] = "2000";
        _factory.Settings["Gateway:Authorization:TimeoutMs"] = "100";
        await using var bob = await _factory.CreateMcpClientAsync(GatewayFactory.Token(_factory.IssuerA, "bob", "sales"));
        var ct = TestContext.Current.CancellationToken;

        var tools = await bob.ListToolsAsync(cancellationToken: ct);
        var result = await bob.CallToolAsync("articles_query", new System.Collections.Generic.Dictionary<string, object?> { ["select"] = JsonSerializer.SerializeToElement("ProductName") }, cancellationToken: ct);

        tools.ShouldBeEmpty();
        result.IsError.ShouldBe(true);
        string.Concat(result.Content.OfType<TextContentBlock>().Select(b => b.Text)).ShouldBe(McpResultMapper.UnavailableMessage);
        _factory.Northwind.Requests.ShouldBeEmpty();
    }

    public async ValueTask DisposeAsync()
    {
        await _factory.DisposeAsync();
        if (_policyFile is not null)
        {
            File.Delete(_policyFile);
        }
    }
}
