using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.AuthAdapters.Opa;
using McpAuthGateway.AuthAdapters.OpenFga;
using McpAuthGateway.Host.Mcp;
using McpAuthGateway.TestKit;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using ModelContextProtocol.Protocol;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Host.IntegrationTests;

/// <summary>The OPA and OpenFGA adapters inside the host: configuration checks at startup, wiring and fail closed.</summary>
public sealed class ExternalPdpHostTests : IAsyncDisposable
{
    private readonly GatewayFactory _factory = new();
    private string? _file;

    [Fact]
    public void Opa_needs_a_base_url()
    {
        _factory.Settings["Gateway:Authorization:Provider"] = OpaDecisionPoint.ProviderName;
        _factory.Settings["Gateway:Authorization:Opa:BaseUrl"] = "";

        var ex = Should.Throw<OptionsValidationException>(() => _factory.CreateClient());

        ex.Message.ShouldContain("Gateway:Authorization:Opa:BaseUrl");
    }

    [Fact]
    public void OpenFga_needs_a_store_and_a_valid_consistency()
    {
        _factory.Settings["Gateway:Authorization:Provider"] = OpenFgaDecisionPoint.ProviderName;
        _factory.Settings["Gateway:Authorization:OpenFga:StoreName"] = "";
        _factory.Settings["Gateway:Authorization:OpenFga:Consistency"] = "EVENTUAL";

        var ex = Should.Throw<OptionsValidationException>(() => _factory.CreateClient());

        ex.Message.ShouldContain("needs a StoreId or a StoreName");
        ex.Message.ShouldContain("Consistency");
    }

    [Fact]
    public void OpenFga_row_filter_on_an_unknown_property_stops_the_host()
    {
        _file = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(_file, """{ "rowFilters": { "secret": { "entity": "Products", "predicate": { "property": "Secret", "eq": 1 } } } }""");
        _factory.Settings["Gateway:Authorization:Provider"] = OpenFgaDecisionPoint.ProviderName;
        _factory.Settings["Gateway:Authorization:OpenFga:RowFiltersFile"] = _file;

        var ex = Should.Throw<InvalidDataException>(() => _factory.CreateClient());

        ex.Message.ShouldContain("'Products.Secret'");
    }

    [Fact]
    public async Task Opa_decides_tools_list_with_one_batch_call_and_sends_the_api_token()
    {
        var opa = new RecordingHandler(request => request.RequestUri!.AbsolutePath switch
        {
            "/v1/data/mcpgw/policy_version" => Json("""{"result":"v1"}"""),
            "/v1/data/mcpgw/decisions" => Json("""{"result":[""" + string.Join(",", Enumerable.Repeat("""{"decision":"permit"}""", Count(request))) + "]}"),
            _ => Json("""{"result":{"decision":"permit"}}"""),
        });
        UseOpa(opa, "http://opa.test/");
        _factory.Settings["Gateway:Authorization:Opa:ApiToken"] = "opa-test-token";
        await using var bob = await _factory.CreateMcpClientAsync(GatewayFactory.Token(_factory.IssuerA, "bob", "sales"));

        var tools = await bob.ListToolsAsync(cancellationToken: TestContext.Current.CancellationToken);

        tools.ShouldNotBeEmpty();
        opa.Paths.Count(p => p == "/v1/data/mcpgw/decisions").ShouldBe(1);
        opa.Authorizations.ShouldAllBe(a => a == "Bearer opa-test-token");
    }

    [Fact]
    public async Task Unreachable_opa_fails_closed()
    {
        UseOpa(new RecordingHandler(_ => throw new HttpRequestException("refused")), "http://opa.test/");
        await using var bob = await _factory.CreateMcpClientAsync(GatewayFactory.Token(_factory.IssuerA, "bob", "sales"));
        var ct = TestContext.Current.CancellationToken;

        var tools = await bob.ListToolsAsync(cancellationToken: ct);
        var result = await bob.CallToolAsync("articles_query", new Dictionary<string, object?> { ["select"] = JsonSerializer.SerializeToElement("ProductName") }, cancellationToken: ct);

        tools.ShouldBeEmpty();
        result.IsError.ShouldBe(true);
        string.Concat(result.Content.OfType<TextContentBlock>().Select(b => b.Text)).ShouldBe(McpResultMapper.UnavailableMessage);
        _factory.Northwind.Requests.ShouldBeEmpty();
    }

    private void UseOpa(RecordingHandler handler, string baseUrl)
    {
        _factory.Settings["Gateway:Authorization:Provider"] = OpaDecisionPoint.ProviderName;
        _factory.Settings["Gateway:Authorization:Opa:BaseUrl"] = baseUrl;
        _factory.ConfigureServices.Add(services => services.AddHttpClient("pdp-" + OpaDecisionPoint.ProviderName).ConfigurePrimaryHttpMessageHandler(() => handler));
    }

    private static int Count(HttpRequestMessage request) =>
        JsonElement.Parse(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult()).GetProperty("input").GetProperty("requests").GetArrayLength();

    private static HttpResponseMessage Json(string json) => new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    public async ValueTask DisposeAsync()
    {
        await _factory.DisposeAsync();
        if (_file is not null)
        {
            File.Delete(_file);
        }
    }

    private sealed class RecordingHandler(Func<HttpRequestMessage, HttpResponseMessage> answer) : HttpMessageHandler
    {
        public List<string> Paths { get; } = [];

        public List<string?> Authorizations { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            lock (Paths)
            {
                Paths.Add(request.RequestUri!.AbsolutePath);
                Authorizations.Add(request.Headers.Authorization?.ToString());
            }

            return Task.FromResult(answer(request));
        }
    }
}
