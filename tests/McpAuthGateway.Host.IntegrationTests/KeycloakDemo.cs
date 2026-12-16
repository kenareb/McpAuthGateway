using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace McpAuthGateway.Host.IntegrationTests;

/// <summary>The Keycloak of <c>docker/docker-compose.yml</c> for external tests; settings come from the environment.</summary>
internal static class KeycloakDemo
{
    // The realm's brute force protection answers concurrent logins of one user with 401, and test classes run in parallel.
    private static readonly SemaphoreSlim OneLogin = new(1, 1);

    public static string? Url { get; } = Environment.GetEnvironmentVariable("MCPGW_KEYCLOAK_URL");

    public static string? Password { get; } = Environment.GetEnvironmentVariable("MCPGW_DEMO_PASSWORD");

    public static string Issuer => $"{Url}/realms/mcp";

    public static string TokenEndpoint => $"{Issuer}/protocol/openid-connect/token";

    public static bool IsMissing => string.IsNullOrEmpty(Url) || string.IsNullOrEmpty(Password);

    /// <summary>Access token of a demo user, issued to <paramref name="client"/> (password grant, local development only).</summary>
    public static async Task<string> TokenAsync(string user, string client = "mcp-client")
    {
        using var http = new HttpClient();
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "password",
            ["client_id"] = client,
            ["username"] = user,
            ["password"] = Password!,
            ["scope"] = "openid",
        });
        await OneLogin.WaitAsync(TestContext.Current.CancellationToken);
        try
        {
            using var response = await http.PostAsync(new Uri(TokenEndpoint), form, TestContext.Current.CancellationToken);
            response.EnsureSuccessStatusCode();
            using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
            return json.RootElement.GetProperty("access_token").GetString()!;
        }
        finally
        {
            OneLogin.Release();
        }
    }
}
