using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Diagnostics;
using McpAuthGateway.Core.Identity;
using McpAuthGateway.Core.Pipeline;
using McpAuthGateway.Host.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

namespace McpAuthGateway.Host.Mcp;

/// <summary>Bridges the MCP SDK to the protocol-independent pipeline. Tools are listed and called dynamically per subject.</summary>
internal static class McpToolHandlers
{
    public static async ValueTask<ListToolsResult> ListAsync(RequestContext<ListToolsRequestParams> context, CancellationToken ct)
    {
        using var activity = GatewayTelemetry.ActivitySource.StartActivity("mcp.request");
        activity?.SetTag("mcp.method", "tools/list");
        var services = context.Services ?? throw new InvalidOperationException("No request services.");
        var tools = await services.GetRequiredService<IToolInvocationPipeline>().ListAsync(CurrentSubject(services), ct).ConfigureAwait(false);
        return new ListToolsResult { Tools = tools.Select(McpResultMapper.ToMcpTool).ToList() };
    }

    public static async ValueTask<CallToolResult> CallAsync(RequestContext<CallToolRequestParams> context, CancellationToken ct)
    {
        using var activity = GatewayTelemetry.ActivitySource.StartActivity("mcp.request");
        activity?.SetTag("mcp.method", "tools/call");
        var services = context.Services ?? throw new InvalidOperationException("No request services.");
        var request = context.Params ?? throw new InvalidOperationException("Missing tool call parameters.");
        var arguments = JsonSerializer.SerializeToElement(request.Arguments ?? new Dictionary<string, JsonElement>());

        var result = await services.GetRequiredService<IToolInvocationPipeline>()
            .InvokeAsync(CurrentSubject(services), request.Name, arguments, ct)
            .ConfigureAwait(false);

        return services.GetRequiredService<McpResultMapper>().Map(result);
    }

    private static Subject CurrentSubject(IServiceProvider services) =>
        services.GetRequiredService<IHttpContextAccessor>().HttpContext?.Features.Get<RequestIdentity>()?.Subject
        ?? throw new InvalidOperationException("MCP request without resolved subject.");
}
