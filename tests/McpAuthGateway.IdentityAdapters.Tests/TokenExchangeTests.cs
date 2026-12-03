using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Connectors;
using McpAuthGateway.Core.Identity;
using McpAuthGateway.IdentityAdapters.TokenExchange;
using McpAuthGateway.TestKit.Identity;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace McpAuthGateway.IdentityAdapters.Tests;

public sealed class TokenExchangeTests : IDisposable
{
    private const string GatewayAudience = "https://mcp-gateway.test";
    private const string Connector = "northwind";

    private readonly TestTokenIssuer _issuer = new("https://idp-a.test/realms/mcp");
    private readonly FakeTokenEndpoint _endpoint;
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 3, 8, 0, 0, TimeSpan.Zero));
    private readonly HttpClient _http;

    public TokenExchangeTests()
    {
        _endpoint = new FakeTokenEndpoint(_issuer, GatewayAudience);
        _http = new HttpClient(_endpoint.CreateHandler());
    }

    private static Dictionary<string, DownstreamTokenOptions> Connectors { get; } = new()
    {
        [Connector] = new DownstreamTokenOptions { Audience = "northwind-api", Scopes = ["odata.read"], CacheSeconds = 60 },
    };

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Exchange_sends_an_rfc8693_request_with_basic_client_authentication()
    {
        var subjectToken = UserToken("alice");

        var token = await Client().ExchangeAsync(new TokenExchangeRequest(new SecretString(subjectToken), "northwind-api", new HashSet<string> { "odata.read", "b" }, null), Ct);

        var request = _endpoint.Requests.ShouldHaveSingleItem();
        request.BasicClientId.ShouldBe(FakeTokenEndpoint.ClientId);
        request.Form["grant_type"].ShouldBe(Rfc8693TokenExchangeClient.GrantType);
        request.Form["subject_token"].ShouldBe(subjectToken);
        request.Form["subject_token_type"].ShouldBe(Rfc8693TokenExchangeClient.AccessTokenType);
        request.Form["audience"].ShouldBe("northwind-api");
        request.Form["scope"].ShouldBe("b odata.read");
        request.Form.ShouldNotContainKey("client_secret");
        request.Form.ShouldNotContainKey("actor_token");

        var principal = await _issuer.ToPrincipalAsync(token.AccessToken.Reveal(), "northwind-api");
        principal.FindFirst("sub")!.Value.ShouldBe("alice");
        token.ExpiresAt.ShouldBe(_time.GetUtcNow().AddSeconds(_endpoint.ExpiresIn));
    }

    [Fact]
    public async Task Exchange_supports_post_authentication_resource_and_actor_token()
    {
        var client = Client(o =>
        {
            o.ClientAuthentication = ClientAuthenticationMethod.ClientSecretPost;
            o.AudienceParameter = AudienceParameter.Resource;
        });

        await client.ExchangeAsync(new TokenExchangeRequest(new SecretString(UserToken("alice")), "https://api.test/", new HashSet<string>(), new SecretString("actor")), Ct);

        var request = _endpoint.Requests.ShouldHaveSingleItem();
        request.BasicClientId.ShouldBeNull();
        request.Form["client_id"].ShouldBe(FakeTokenEndpoint.ClientId);
        request.Form["client_secret"].ShouldBe(_endpoint.ClientSecret);
        request.Form["resource"].ShouldBe("https://api.test/");
        request.Form["actor_token"].ShouldBe("actor");
        request.Form.ShouldNotContainKey("scope");
        request.Form.ShouldNotContainKey("audience");
    }

    [Fact]
    public async Task Rejected_exchange_reports_only_the_error_code()
    {
        var subjectToken = UserToken("alice");
        _endpoint.FailWith = "invalid_grant";

        var ex = await Should.ThrowAsync<TokenEndpointException>(async () =>
            await Client().ExchangeAsync(new TokenExchangeRequest(new SecretString(subjectToken), "northwind-api", new HashSet<string>(), null), Ct));

        ex.Message.ShouldBe("Token endpoint rejected the request (400, invalid_grant).");
        ex.Message.ShouldNotContain(subjectToken);
    }

    [Fact]
    public async Task Wrong_client_secret_is_rejected()
    {
        var client = Client(o => o.ClientSecret = "wrong");

        var ex = await Should.ThrowAsync<TokenEndpointException>(async () =>
            await client.ExchangeAsync(new TokenExchangeRequest(new SecretString(UserToken("alice")), "northwind-api", new HashSet<string>(), null), Ct));

        ex.Message.ShouldContain("invalid_client");
    }

    [Fact]
    public async Task Subject_token_for_another_audience_is_rejected_by_the_idp()
    {
        var foreign = _issuer.CreateToken("https://other.test", new Dictionary<string, object> { ["sub"] = "alice" });

        await Should.ThrowAsync<TokenEndpointException>(async () =>
            await Client().ExchangeAsync(new TokenExchangeRequest(new SecretString(foreign), "northwind-api", new HashSet<string>(), null), Ct));
    }

    [Theory]
    [InlineData("""{"token_type":"Bearer"}""", "no access_token")]
    [InlineData("""{"access_token":"x","token_type":"N_A"}""", "not a bearer token")]
    [InlineData("""not json""", "not valid JSON")]
    [InlineData("""[]""", "no access_token")]
    public async Task Unusable_responses_fail(string body, string expected)
    {
        var client = new Rfc8693TokenExchangeClient(() => new HttpClient(new StaticHandler(HttpStatusCode.OK, body)), Options(), _time);

        var ex = await Should.ThrowAsync<TokenEndpointException>(async () =>
            await client.ExchangeAsync(new TokenExchangeRequest(new SecretString("t"), "a", new HashSet<string>(), null), Ct));

        ex.Message.ShouldContain(expected);
    }

    [Fact]
    public async Task Missing_expires_in_defaults_to_a_short_lifetime()
    {
        var client = new Rfc8693TokenExchangeClient(() => new HttpClient(new StaticHandler(HttpStatusCode.OK, """{"access_token":"x"}""")), Options(), _time);

        var token = await client.ExchangeAsync(new TokenExchangeRequest(new SecretString("t"), "a", new HashSet<string>(), null), Ct);

        token.ExpiresAt.ShouldBe(_time.GetUtcNow().AddSeconds(60));
        token.ToString().ShouldNotContain("x\"");
    }

    [Fact]
    public async Task Error_without_json_is_reported_without_body()
    {
        var client = new Rfc8693TokenExchangeClient(() => new HttpClient(new StaticHandler(HttpStatusCode.BadGateway, "<html>secret stack</html>")), Options(), _time);

        var ex = await Should.ThrowAsync<TokenEndpointException>(async () =>
            await client.ExchangeAsync(new TokenExchangeRequest(new SecretString("t"), "a", new HashSet<string>(), null), Ct));

        ex.Message.ShouldBe("Token endpoint rejected the request (502, no error code).");
    }

    [Fact]
    public async Task Oversized_response_fails()
    {
        var client = new Rfc8693TokenExchangeClient(() => new HttpClient(new StaticHandler(HttpStatusCode.OK, new string('x', 70_000))), Options(), _time);

        var ex = await Should.ThrowAsync<TokenEndpointException>(async () =>
            await client.ExchangeAsync(new TokenExchangeRequest(new SecretString("t"), "a", new HashSet<string>(), null), Ct));

        ex.Message.ShouldContain("too large");
    }

    [Fact]
    public async Task Unreachable_endpoint_fails()
    {
        var client = new Rfc8693TokenExchangeClient(() => new HttpClient(new ThrowingHandler()), Options(), _time);

        await Should.ThrowAsync<TokenEndpointException>(async () =>
            await client.ExchangeAsync(new TokenExchangeRequest(new SecretString("t"), "a", new HashSet<string>(), null), Ct));
    }

    [Fact]
    public void Invalid_endpoint_configuration_is_rejected()
    {
        Should.Throw<ArgumentException>(() => new Rfc8693TokenExchangeClient(() => _http, new TokenEndpointOptions { TokenEndpoint = "relative", ClientId = "c" }, _time));
        Should.Throw<ArgumentException>(() => new Rfc8693TokenExchangeClient(() => _http, new TokenEndpointOptions { TokenEndpoint = FakeTokenEndpoint.Url }, _time));
    }

    [Fact]
    public async Task Provider_exchanges_the_callers_token_and_caches_per_subject()
    {
        var accessor = new Accessor();
        var provider = new TokenExchangeCredentialProvider(accessor, Client(), Connectors, _time);

        accessor.Token = UserToken("alice");
        var alice1 = await provider.GetAsync(Request("alice"), Ct);
        var alice2 = await provider.GetAsync(Request("alice"), Ct);
        accessor.Token = UserToken("bob");
        var bob = await provider.GetAsync(Request("bob"), Ct);

        _endpoint.Requests.Count.ShouldBe(2);
        alice2.AccessToken!.Reveal().ShouldBe(alice1.AccessToken!.Reveal());
        bob.AccessToken!.Reveal().ShouldNotBe(alice1.AccessToken.Reveal());
        (await _issuer.ToPrincipalAsync(bob.AccessToken.Reveal(), "northwind-api")).FindFirst("sub")!.Value.ShouldBe("bob");
        alice1.Mode.ShouldBe(DownstreamAuthMode.TokenExchange);
    }

    [Fact]
    public async Task Same_subject_id_from_another_issuer_is_not_served_from_the_cache()
    {
        var accessor = new Accessor { Token = UserToken("alice") };
        var provider = new TokenExchangeCredentialProvider(accessor, Client(), Connectors, _time);

        await provider.GetAsync(Request("alice"), Ct);
        await provider.GetAsync(Request("alice", "https://idp-b.test/"), Ct);

        _endpoint.Requests.Count.ShouldBe(2);
    }

    [Fact]
    public async Task Cached_token_expires_before_the_token_does()
    {
        _endpoint.ExpiresIn = 30;
        var accessor = new Accessor { Token = UserToken("alice") };
        var provider = new TokenExchangeCredentialProvider(accessor, Client(), Connectors, _time);

        await provider.GetAsync(Request("alice"), Ct);
        _time.Advance(TimeSpan.FromSeconds(19));
        await provider.GetAsync(Request("alice"), Ct);
        _time.Advance(TimeSpan.FromSeconds(2));
        await provider.GetAsync(Request("alice"), Ct);

        _endpoint.Requests.Count.ShouldBe(2);
    }

    [Fact]
    public async Task Short_lived_tokens_are_not_cached()
    {
        _endpoint.ExpiresIn = 5;
        var accessor = new Accessor { Token = UserToken("alice") };
        var provider = new TokenExchangeCredentialProvider(accessor, Client(), Connectors, _time);

        await provider.GetAsync(Request("alice"), Ct);
        await provider.GetAsync(Request("alice"), Ct);

        _endpoint.Requests.Count.ShouldBe(2);
    }

    [Fact]
    public async Task Provider_fails_closed()
    {
        var accessor = new Accessor { Token = UserToken("alice") };
        var provider = new TokenExchangeCredentialProvider(accessor, Client(), Connectors, _time);

        await Should.ThrowAsync<InvalidOperationException>(async () => await provider.GetAsync(Request("alice") with { ConnectorName = "unknown" }, Ct));
        await Should.ThrowAsync<InvalidOperationException>(async () => await provider.GetAsync(Request("alice") with { Mode = DownstreamAuthMode.ClientCredentials }, Ct));
        _endpoint.FailWith = "invalid_grant";
        await Should.ThrowAsync<TokenEndpointException>(async () => await provider.GetAsync(Request("alice"), Ct));
        _endpoint.Requests.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Client_credentials_carry_the_gateway_identity_and_are_cached()
    {
        var provider = new ClientCredentialsCredentialProvider(new ClientCredentialsTokenClient(() => _http, Options(), _time), Connectors, _time);

        var first = await provider.GetAsync(Request("alice") with { Mode = DownstreamAuthMode.ClientCredentials }, Ct);
        var second = await provider.GetAsync(Request("bob") with { Mode = DownstreamAuthMode.ClientCredentials }, Ct);

        var request = _endpoint.Requests.ShouldHaveSingleItem();
        request.Form["grant_type"].ShouldBe("client_credentials");
        request.Form.ShouldNotContainKey("subject_token");
        second.AccessToken!.Reveal().ShouldBe(first.AccessToken!.Reveal());
        (await _issuer.ToPrincipalAsync(first.AccessToken.Reveal(), "northwind-api")).FindFirst("sub")!.Value.ShouldBe("service-account-gateway");
        await Should.ThrowAsync<InvalidOperationException>(async () => await provider.GetAsync(Request("alice"), Ct));
    }

    [Fact]
    public async Task Router_dispatches_by_mode()
    {
        var accessor = new Accessor { Token = UserToken("alice") };
        var router = new CredentialProviderRouter(new Dictionary<DownstreamAuthMode, IConnectorCredentialProvider>
        {
            [DownstreamAuthMode.TokenExchange] = new TokenExchangeCredentialProvider(accessor, Client(), Connectors, _time),
        });

        (await router.GetAsync(Request("alice") with { Mode = DownstreamAuthMode.None }, Ct)).ShouldBe(ConnectorCredential.Anonymous);
        (await router.GetAsync(Request("alice"), Ct)).Mode.ShouldBe(DownstreamAuthMode.TokenExchange);
        await Should.ThrowAsync<InvalidOperationException>(async () => await router.GetAsync(Request("alice") with { Mode = DownstreamAuthMode.ClientCredentials }, Ct));
    }

    public void Dispose()
    {
        _http.Dispose();
        _endpoint.Dispose();
        _issuer.Dispose();
    }

    private static ConnectorCredentialRequest Request(string subject, string issuer = "https://idp-a.test/realms/mcp") =>
        new(Connector, new Subject(issuer, subject, null, "mcp-client", new HashSet<string>(), new HashSet<string>()), DownstreamAuthMode.TokenExchange);

    private string UserToken(string subject) =>
        _issuer.CreateToken(GatewayAudience, new Dictionary<string, object> { ["sub"] = subject, ["azp"] = "mcp-client" });

    private TokenEndpointOptions Options(Action<TokenEndpointOptions>? configure = null)
    {
        var options = new TokenEndpointOptions { TokenEndpoint = FakeTokenEndpoint.Url, ClientId = FakeTokenEndpoint.ClientId, ClientSecret = _endpoint.ClientSecret };
        configure?.Invoke(options);
        return options;
    }

    private Rfc8693TokenExchangeClient Client(Action<TokenEndpointOptions>? configure = null) => new(() => _http, Options(configure), _time);

    private sealed class Accessor : ISubjectTokenAccessor
    {
        public string Token { get; set; } = string.Empty;

        public SecretString GetSubjectToken() => new(Token);
    }

    private sealed class StaticHandler(HttpStatusCode status, string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
    }

    private sealed class ThrowingHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new HttpRequestException("connection refused");
    }
}
