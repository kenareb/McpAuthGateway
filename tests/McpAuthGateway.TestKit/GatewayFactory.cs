using System;
using System.Collections.Generic;
using System.Net.Http.Headers;
using System.Threading.Tasks;
using McpAuthGateway.ApiConnectors.Northwind;
using McpAuthGateway.TestKit.Fakes;
using McpAuthGateway.TestKit.Identity;
using McpAuthGateway.TestKit.OData;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using ModelContextProtocol.Client;

namespace McpAuthGateway.TestKit;

/// <summary>
/// In-process gateway with two trusted test issuers (A and B), a scriptable PDP and no network dependencies.
/// Configure <see cref="Settings"/> and <see cref="ConfigureServices"/> before the first request.
/// </summary>
public class GatewayFactory : WebApplicationFactory<Program>
{
    public const string Audience = "https://mcp-gateway.test";

    public TestTokenIssuer IssuerA { get; } = new("https://idp-a.test/realms/mcp");

    public TestTokenIssuer IssuerB { get; } = new("https://idp-b.test/");

    /// <summary>Issuer that is not trusted by the gateway.</summary>
    public TestTokenIssuer Untrusted { get; } = new("https://evil.test/");

    public FakeDecisionPoint Pdp { get; } = new();

    /// <summary>Stand-in for the Northwind service; the gateway never calls the public service in tests.</summary>
    public FakeODataServer Northwind { get; } = new();

    /// <summary>Token endpoint of issuer A for the downstream credential modes (token exchange, client credentials).</summary>
    public FakeTokenEndpoint TokenEndpoint { get; }

    public Dictionary<string, string?> Settings { get; } = new();

    public List<Action<IServiceCollection>> ConfigureServices { get; } = [];

    public GatewayFactory()
    {
        TokenEndpoint = new FakeTokenEndpoint(IssuerA, Audience);
        Settings["Gateway:DownstreamAuth:TokenEndpoint"] = FakeTokenEndpoint.Url;
        Settings["Gateway:DownstreamAuth:ClientId"] = FakeTokenEndpoint.ClientId;
        Settings["Gateway:DownstreamAuth:ClientSecret"] = TokenEndpoint.ClientSecret;
        Settings["Gateway:CanonicalUri"] = Audience;
        Settings["Gateway:ExposeDeniedAttributes"] = "false";
        Settings["Gateway:Authorization:Provider"] = FakeDecisionPoint.ProviderName;
        Settings["Gateway:Authorization:DecisionCacheSeconds"] = "0";
        Settings["Gateway:RateLimit:PermitLimit"] = "1000";
        Settings["Gateway:Connectors:Northwind:BaseUrl"] = FakeODataServer.BaseUrl;
        AddProvider(0, "a", TestIdentityProfile.Type, IssuerA.Issuer);
        AddProvider(1, "b", TestIdentityProfile.Type, IssuerB.Issuer);
    }

    public void AddProvider(int index, string name, string type, string issuer)
    {
        Settings[$"Gateway:Identity:Providers:{index}:Name"] = name;
        Settings[$"Gateway:Identity:Providers:{index}:Type"] = type;
        Settings[$"Gateway:Identity:Providers:{index}:Issuer"] = issuer;
    }

    /// <summary>Token with a flat <c>roles</c> claim for <see cref="TestIdentityProfile"/>.</summary>
    public static string Token(TestTokenIssuer issuer, string subject, params string[] roles) =>
        issuer.CreateToken(Audience, new Dictionary<string, object>
        {
            ["sub"] = subject,
            ["azp"] = "mcp-client",
            ["scope"] = "mcp:tools",
            ["roles"] = roles,
        });

    public async Task<McpClient> CreateMcpClientAsync(string token, string? protocolVersion = null)
    {
        var http = CreateClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        var transport = new HttpClientTransport(
            new HttpClientTransportOptions { Endpoint = new Uri(http.BaseAddress!, "/mcp"), TransportMode = HttpTransportMode.StreamableHttp },
            http,
            loggerFactory: null,
            ownsHttpClient: true);
        return await McpClient.CreateAsync(transport, new McpClientOptions { ProtocolVersion = protocolVersion }).ConfigureAwait(false);
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.UseEnvironment("Testing");
        foreach (var (key, value) in Settings)
        {
            builder.UseSetting(key, value);
        }

        builder.ConfigureTestServices(services =>
        {
            services.AddSingleton(TestIdentityProfile.Registration);
            services.AddSingleton(Pdp.Registration);
            services.AddHttpClient(NorthwindModel.ConnectorName).ConfigurePrimaryHttpMessageHandler(Northwind.CreateHandler);
            services.AddHttpClient("token-endpoint").ConfigurePrimaryHttpMessageHandler(TokenEndpoint.CreateHandler);
            services.PostConfigureAll<JwtBearerOptions>(o =>
            {
                var issuer = o.TokenValidationParameters.ValidIssuer;
                foreach (var candidate in new[] { IssuerA, IssuerB, Untrusted })
                {
                    if (candidate.Issuer == issuer)
                    {
                        var configuration = new OpenIdConnectConfiguration { Issuer = issuer };
                        configuration.SigningKeys.Add(candidate.Key);
                        o.Configuration = configuration;
                        o.ConfigurationManager = new StaticConfigurationManager<OpenIdConnectConfiguration>(configuration);
                    }
                }
            });

            foreach (var configure in ConfigureServices)
            {
                configure(services);
            }
        });
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            IssuerA.Dispose();
            IssuerB.Dispose();
            Untrusted.Dispose();
            TokenEndpoint.Dispose();
            Northwind.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }

        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        await Northwind.DisposeAsync().ConfigureAwait(false);
        await base.DisposeAsync().ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }
}
