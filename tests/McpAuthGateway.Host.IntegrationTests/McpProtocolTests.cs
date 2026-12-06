using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Host.Mcp;
using McpAuthGateway.TestKit;
using ModelContextProtocol.Protocol;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Host.IntegrationTests;

public sealed class McpProtocolTests : GatewayTestBase
{
    private static readonly Dictionary<string, object?> Args = new() { ["q"] = "chai" };

    [Fact]
    public async Task ListTools_ShowsOnlyPermittedTools()
    {
        await using var client = await Factory.CreateMcpClientAsync(ReaderToken());

        var tools = await client.ListToolsAsync(cancellationToken: TestContext.Current.CancellationToken);

        tools.Select(t => t.Name).ShouldBe(["products_read"]);
    }

    [Fact]
    public async Task CallTool_Permitted_InvokesConnector()
    {
        await using var client = await Factory.CreateMcpClientAsync(ReaderToken());

        var result = await client.CallToolAsync("products_read", Args, cancellationToken: TestContext.Current.CancellationToken);

        result.IsError.ShouldNotBe(true);
        Text(result).ShouldContain("\"operation\":\"Echo\"");
        Connector.Calls.Single().OnBehalfOf.SubjectId.ShouldBe("alice");
    }

    [Fact]
    public async Task CallTool_SecondTrustedIssuer_IsAccepted()
    {
        await using var client = await Factory.CreateMcpClientAsync(GatewayFactory.Token(Factory.IssuerB, "bob", "reader"));

        var result = await client.CallToolAsync("products_read", Args, cancellationToken: TestContext.Current.CancellationToken);

        result.IsError.ShouldNotBe(true);
        Connector.Calls.Single().OnBehalfOf.Issuer.ShouldBe(Factory.IssuerB.Issuer);
    }

    [Fact]
    public async Task CallTool_DeniedAndUnknownTool_AreIndistinguishable()
    {
        await using var client = await Factory.CreateMcpClientAsync(ReaderToken());
        var ct = TestContext.Current.CancellationToken;

        var denied = await client.CallToolAsync("products_write", Args, cancellationToken: ct);
        var unknown = await client.CallToolAsync("does_not_exist", Args, cancellationToken: ct);

        denied.IsError.ShouldBe(true);
        unknown.IsError.ShouldBe(true);
        Text(denied).ShouldBe(McpResultMapper.UnavailableMessage);
        Text(unknown).ShouldBe(Text(denied));
        Connector.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task CallTool_FineDenyWithExposeDeniedAttributes_NamesAttributes()
    {
        Factory.Settings["Gateway:ExposeDeniedAttributes"] = "true";
        Factory.Pdp.Decide = request => request.Attributes.Count == 0
            ? Permit.Unconstrained
            : new Deny("attribute_denied", request.Attributes);
        await using var client = await Factory.CreateMcpClientAsync(ReaderToken());

        var result = await client.CallToolAsync("products_read", Args, cancellationToken: TestContext.Current.CancellationToken);

        result.IsError.ShouldBe(true);
        Text(result).ShouldContain("Products.UnitPrice");
    }

    // A key read only for paging was not named by the caller, so the message must not tell them to remove it.
    [Theory]
    [InlineData(false, "Listing requires read access to the key field(s) Products.ProductID, which are used for sorting and paging.")]
    [InlineData(true, "Access denied to: Products.ProductID. Remove these fields from select, filter, orderby and expand.")]
    public async Task CallTool_DeniedPagingKey_GetsItsOwnHint(bool alsoSelected, string expected)
    {
        Factory.Settings["Gateway:ExposeDeniedAttributes"] = "true";
        List<AttributeRef> denied = [new("Products", "ProductID", AttributeUsage.Paged, "article:read")];
        if (alsoSelected)
        {
            denied.Add(new("Products", "ProductID", AttributeUsage.Selected, "article:read"));
        }

        Factory.Pdp.Decide = request => request.Attributes.Count == 0 ? Permit.Unconstrained : new Deny("attribute_denied", denied);
        await using var client = await Factory.CreateMcpClientAsync(ReaderToken());

        var result = await client.CallToolAsync("products_read", Args, cancellationToken: TestContext.Current.CancellationToken);

        Text(result).ShouldBe(expected);
    }

    [Fact]
    public async Task CallTool_DeniedNamedFieldAndPagingKey_GetsBothHints()
    {
        Factory.Settings["Gateway:ExposeDeniedAttributes"] = "true";
        Factory.Pdp.Decide = request => request.Attributes.Count == 0
            ? Permit.Unconstrained
            : new Deny("attribute_denied", [new("Products", "UnitPrice", AttributeUsage.Selected, "price:read"), new("Products", "ProductID", AttributeUsage.Paged, "article:read")]);
        await using var client = await Factory.CreateMcpClientAsync(ReaderToken());

        var result = await client.CallToolAsync("products_read", Args, cancellationToken: TestContext.Current.CancellationToken);

        Text(result).ShouldBe("Access denied to: Products.UnitPrice. Remove these fields from select, filter, orderby and expand. "
            + "Listing requires read access to the key field(s) Products.ProductID, which are used for sorting and paging.");
    }

    [Fact]
    public async Task CallTool_FineDenyWithoutExposure_IsGeneric()
    {
        Factory.Pdp.Decide = request => request.Attributes.Count == 0
            ? Permit.Unconstrained
            : new Deny("attribute_denied", request.Attributes);
        await using var client = await Factory.CreateMcpClientAsync(ReaderToken());

        var result = await client.CallToolAsync("products_read", Args, cancellationToken: TestContext.Current.CancellationToken);

        Text(result).ShouldBe(McpResultMapper.UnavailableMessage);
    }

    [Fact]
    public async Task PdpFailure_FailsClosed()
    {
        Factory.Pdp.Throw = new System.InvalidOperationException("pdp down");
        await using var client = await Factory.CreateMcpClientAsync(ReaderToken());
        var ct = TestContext.Current.CancellationToken;

        var tools = await client.ListToolsAsync(cancellationToken: ct);
        var result = await client.CallToolAsync("products_read", Args, cancellationToken: ct);

        tools.ShouldBeEmpty();
        Text(result).ShouldBe(McpResultMapper.UnavailableMessage);
        Connector.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task Client_NegotiatesProtocolVersion_2025_11_25()
    {
        await using var client = await Factory.CreateMcpClientAsync(ReaderToken(), "2025-11-25");

        client.NegotiatedProtocolVersion.ShouldBe("2025-11-25");
    }

    private static string Text(CallToolResult result) =>
        string.Concat(result.Content.OfType<TextContentBlock>().Select(b => b.Text));
}
