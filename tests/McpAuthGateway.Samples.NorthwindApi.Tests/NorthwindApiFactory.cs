using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Samples.NorthwindApi.Security;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace McpAuthGateway.Samples.NorthwindApi.Tests;

/// <summary>The service in-process, with a test issuer instead of Keycloak and a scripted OPA.</summary>
public sealed class NorthwindApiFactory : WebApplicationFactory<NorthwindController>
{
    public const string Issuer = "https://idp.test/realms/mcp";
    public const string Gateway = "http://localhost:8089/mcp";
    public const string Permit = """{"result":{"decision":"permit","constraints":[]}}""";
    public const string UkOnly = """{"result":{"decision":"permit","constraints":[{"entity":"Employees","predicate":{"property":"Country","eq":"UK"}}]}}""";

    // IdentityModel caches signature providers by key id, so all tests share one key.
    private static readonly RsaSecurityKey Key = new(RSA.Create(2048)) { KeyId = "test" };

    public ScriptedOpa Opa { get; } = new();

    public static string Token(string audience = "northwind-api", string scope = "odata.read", string azp = Gateway, string typ = "Bearer", string[]? roles = null) =>
        new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = audience,
            Expires = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(Key, SecurityAlgorithms.RsaSha256),
            Claims = new Dictionary<string, object>
            {
                ["sub"] = "user-1",
                ["azp"] = azp,
                ["typ"] = typ,
                ["scope"] = scope,
                ["realm_access"] = new Dictionary<string, object> { ["roles"] = roles ?? ["hr", "offline_access", "default-roles-mcp"] },
            },
        });

    public async Task<(HttpStatusCode Status, JsonElement Body)> GetAsync(string query, string? token)
    {
        using var client = CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(query, UriKind.RelativeOrAbsolute));
        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        var text = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        return (response.StatusCode, text.Length == 0 ? default : JsonSerializer.Deserialize<JsonElement>(text));
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseSetting("Northwind:Token:Issuer", Issuer);
        builder.UseSetting("Northwind:Token:AuthorizedParty", Gateway);
        builder.ConfigureServices(services =>
        {
            services.PostConfigure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, o =>
            {
                var configuration = new OpenIdConnectConfiguration { Issuer = Issuer };
                configuration.SigningKeys.Add(Key);
                o.ConfigurationManager = new StaticConfigurationManager<OpenIdConnectConfiguration>(configuration);
            });
            services.AddHttpClient<OpaClient>().ConfigurePrimaryHttpMessageHandler(() => Opa);
        });
    }
}

public sealed class ScriptedOpa : HttpMessageHandler
{
    public string Answer { get; set; } = NorthwindApiFactory.Permit;

    public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;

    public bool Unreachable { get; set; }

    public List<JsonElement> Inputs { get; } = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (Unreachable)
        {
            throw new HttpRequestException("connection refused");
        }

        var body = JsonSerializer.Deserialize<JsonElement>(await request.Content!.ReadAsStringAsync(cancellationToken));
        Inputs.Add(body.GetProperty("input"));
        return new HttpResponseMessage(Status) { Content = new StringContent(Answer, Encoding.UTF8, "application/json") };
    }
}
