using System.Collections.Generic;
using System.Text.Json;
using McpAuthGateway.Core.Connectors;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Core.Tests;

public sealed class SecretStringTests
{
    private const string Token = "eyJhbGciOiJSUzI1NiJ9.secret";

    [Fact]
    public void Never_shows_value_in_text_or_json()
    {
        var secret = new SecretString(Token);
        var request = new TokenExchangeRequest(secret, "https://northwind-api.example.com", new HashSet<string> { "odata.read" }, null);

        secret.ToString().ShouldNotContain(Token);
        request.ToString().ShouldNotContain(Token);
        JsonSerializer.Serialize(request).ShouldNotContain(Token);
        secret.Reveal().ShouldBe(Token);
    }
}
