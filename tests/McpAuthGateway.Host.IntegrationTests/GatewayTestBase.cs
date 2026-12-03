using System;
using System.Threading.Tasks;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Connectors;
using McpAuthGateway.Core.Tools;
using McpAuthGateway.TestKit;
using McpAuthGateway.TestKit.Fakes;
using Microsoft.Extensions.DependencyInjection;

namespace McpAuthGateway.Host.IntegrationTests;

/// <summary>One fresh gateway per test with a read tool, a write tool and an echo connector.</summary>
public abstract class GatewayTestBase : IAsyncDisposable
{
    public static readonly AttributeRef ProductPrice = new("Products", "UnitPrice", AttributeUsage.Selected, "read");

    protected GatewayTestBase()
    {
        Factory = new GatewayFactory();
        Factory.ConfigureServices.Add(services =>
        {
            services.AddSingleton<IApiConnector>(Connector);
            services.AddSingleton<IToolCatalogContributor>(new StaticToolContributor(
                StaticToolContributor.EchoTool("products_read", "read", ProductPrice),
                StaticToolContributor.EchoTool("products_write", "write")));
        });

        // Default policy: "read" is permitted for role "reader", everything else is denied.
        Factory.Pdp.Decide = request => request.Action == "read" && request.Subject.Roles.Contains("reader")
            ? Permit.Unconstrained
            : Deny.Because("no_role");
    }

    protected GatewayFactory Factory { get; }

    protected EchoConnector Connector { get; } = new();

    protected string ReaderToken() => GatewayFactory.Token(Factory.IssuerA, "alice", "reader");

    public async ValueTask DisposeAsync()
    {
        await Factory.DisposeAsync().ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }
}
