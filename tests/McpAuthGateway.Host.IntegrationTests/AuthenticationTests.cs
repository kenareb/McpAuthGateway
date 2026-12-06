using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using McpAuthGateway.TestKit;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Host.IntegrationTests;

public sealed class AuthenticationTests : GatewayTestBase
{
    private const string Initialize = """
        {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}
        """;

    [Fact]
    public async Task NoToken_Returns401WithResourceMetadata()
    {
        using var response = await PostMcpAsync(token: null);

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        ResourceMetadataUrl(response).ShouldNotBeNull();
    }

    [Fact]
    public async Task ResourceMetadata_AdvertisesCanonicalUriAndIssuers()
    {
        using var challenge = await PostMcpAsync(token: null);
        var metadataUrl = new Uri(ResourceMetadataUrl(challenge)!);
        using var http = Factory.CreateClient();

        var json = await http.GetStringAsync(new Uri(metadataUrl.PathAndQuery, UriKind.Relative), TestContext.Current.CancellationToken);
        using var doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("resource").GetString().ShouldBe(GatewayFactory.Audience);
        doc.RootElement.GetProperty("authorization_servers").EnumerateArray().Select(e => e.GetString())
            .ShouldBe([Factory.IssuerA.Issuer, Factory.IssuerB.Issuer], ignoreOrder: true);
    }

    public static TheoryData<string> RejectedTokens => ["untrusted-issuer", "wrong-audience", "expired", "forged-signature", "garbage"];

    [Theory]
    [MemberData(nameof(RejectedTokens))]
    public async Task InvalidToken_Returns401(string kind)
    {
        var claims = new Dictionary<string, object> { ["sub"] = "alice", ["azp"] = "mcp-client", ["roles"] = new[] { "reader" } };
        var token = kind switch
        {
            "untrusted-issuer" => Factory.Untrusted.CreateToken(GatewayFactory.Audience, claims),
            "wrong-audience" => Factory.IssuerA.CreateToken("https://other-resource.test", claims),
            "expired" => Factory.IssuerA.CreateToken(GatewayFactory.Audience, claims, lifetime: TimeSpan.FromMinutes(-5)),
            "forged-signature" => Factory.IssuerA.CreateToken(GatewayFactory.Audience, claims, signingKeyOverride: Factory.Untrusted.Key),
            _ => "not-a-jwt",
        };

        using var response = await PostMcpAsync(token);

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task TokenOfIssuerB_SignedByIssuerA_Returns401()
    {
        var claims = new Dictionary<string, object> { ["sub"] = "alice", ["azp"] = "mcp-client" };
        var token = Factory.IssuerA.CreateToken(GatewayFactory.Audience, claims, issuerOverride: Factory.IssuerB.Issuer);

        using var response = await PostMcpAsync(token);

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task MissingMandatoryClaim_Returns403()
    {
        var token = Factory.IssuerA.CreateToken(GatewayFactory.Audience, new Dictionary<string, object> { ["sub"] = "alice" });

        using var response = await PostMcpAsync(token);

        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        Connector.Calls.ShouldBeEmpty();
    }

    // RFC 9068: with ValidTypes configured, only tokens whose header typ matches are accepted (e.g. no ID tokens).
    [Theory]
    [InlineData("at+jwt", HttpStatusCode.OK)]
    [InlineData("JWT", HttpStatusCode.Unauthorized)]
    [InlineData(null, HttpStatusCode.Unauthorized)]
    public async Task ConfiguredValidTypes_AreEnforced(string? headerType, HttpStatusCode expected)
    {
        Factory.Settings["Gateway:Identity:Providers:0:ValidTypes:0"] = "at+jwt";
        var claims = new Dictionary<string, object> { ["sub"] = "alice", ["azp"] = "mcp-client", ["roles"] = new[] { "reader" } };
        var token = Factory.IssuerA.CreateToken(GatewayFactory.Audience, claims, headerType: headerType);

        using var response = await PostMcpAsync(token);

        response.StatusCode.ShouldBe(expected);
    }

    [Fact]
    public async Task ValidToken_IsAccepted()
    {
        using var response = await PostMcpAsync(ReaderToken());

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Theory]
    [InlineData("/healthz")]
    [InlineData("/readyz")]
    public async Task HealthEndpoints_AreAnonymousAndHealthy(string path)
    {
        using var http = Factory.CreateClient();

        using var response = await http.GetAsync(new Uri(path, UriKind.Relative), TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    private async Task<HttpResponseMessage> PostMcpAsync(string? token)
    {
        using var http = Factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri("/mcp", UriKind.Relative))
        {
            Content = new StringContent(Initialize, Encoding.UTF8, "application/json"),
        };
        request.Headers.Accept.ParseAdd("application/json");
        request.Headers.Accept.ParseAdd("text/event-stream");
        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return await http.SendAsync(request, TestContext.Current.CancellationToken);
    }

    private static string? ResourceMetadataUrl(HttpResponseMessage response)
    {
        var challenge = response.Headers.WwwAuthenticate.FirstOrDefault(h => h.Scheme == "Bearer")?.Parameter;
        if (challenge is null)
        {
            return null;
        }

        const string Key = "resource_metadata=\"";
        var start = challenge.IndexOf(Key, StringComparison.Ordinal);
        if (start < 0)
        {
            return null;
        }

        start += Key.Length;
        return challenge[start..challenge.IndexOf('"', start)];
    }
}
